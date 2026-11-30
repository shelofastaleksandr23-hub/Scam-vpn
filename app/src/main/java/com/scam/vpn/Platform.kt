package com.scam.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import io.nekohasekai.libbox.BridgeOptions
import io.nekohasekai.libbox.BridgeSession
import io.nekohasekai.libbox.CommandServerHandler
import io.nekohasekai.libbox.ConnectionOwner
import io.nekohasekai.libbox.InterfaceUpdateListener
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.LocalDNSTransport
import io.nekohasekai.libbox.NeighborUpdateListener
import io.nekohasekai.libbox.NetworkInterface
import io.nekohasekai.libbox.NetworkInterfaceIterator
import io.nekohasekai.libbox.PlatformInterface
import io.nekohasekai.libbox.PlatformUser
import io.nekohasekai.libbox.ShellSession
import io.nekohasekai.libbox.StringIterator
import io.nekohasekai.libbox.SystemProxyStatus
import io.nekohasekai.libbox.TunOptions
import io.nekohasekai.libbox.WIFIState
import java.util.Collections
import java.net.NetworkInterface as JNetworkInterface

class StrIter(private val items: List<String>) : StringIterator {
    private var i = 0
    override fun hasNext(): Boolean = i < items.size
    override fun len(): Int = items.size - i
    override fun next(): String = if (i < items.size) items[i++] else ""
}

class IfaceIter(private val items: List<NetworkInterface>) : NetworkInterfaceIterator {
    private var i = 0
    override fun hasNext(): Boolean = i < items.size
    override fun next(): NetworkInterface = items[i++]
}

/** Колбэки, которыми ядро просит у приложения системные вещи: TUN, защиту сокетов, сеть. */
class Platform(ctx: Context) : PlatformInterface {

    private val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private val lock = Any()
    private val nets = LinkedHashMap<Network, NetworkCapabilities>()
    private var callback: ConnectivityManager.NetworkCallback? = null
    private var lastReported: String? = null

    override fun localDNSTransport(): LocalDNSTransport? = null

    override fun usePlatformAutoDetectInterfaceControl(): Boolean = true

    override fun autoDetectInterfaceControl(fd: Int) {
        CoreManager.vpn?.protect(fd)
    }

    override fun openTun(options: TunOptions): Int {
        val svc = CoreManager.vpn ?: throw Exception("VPN-служба не запущена")
        return svc.openTun(options)
    }

    // ---------- слежение за физической сетью (без самого VPN) ----------

    override fun startDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
        closeMonitor()
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                synchronized(lock) { cm.getNetworkCapabilities(network)?.let { nets[network] = it } }
                report(listener)
            }

            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                synchronized(lock) { nets[network] = caps }
                report(listener)
            }

            override fun onLost(network: Network) {
                synchronized(lock) { nets.remove(network) }
                report(listener)
            }
        }
        callback = cb
        lastReported = null
        cm.registerNetworkCallback(request, cb)
    }

    override fun closeDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
        closeMonitor()
    }

    private fun closeMonitor() {
        callback?.let { runCatching { cm.unregisterNetworkCallback(it) } }
        callback = null
        synchronized(lock) { nets.clear() }
    }

    private fun rank(c: NetworkCapabilities): Int = when {
        c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 0
        c.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> 1
        c.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> 2
        else -> 3
    }

    private fun best(): Network? = synchronized(lock) {
        nets.entries
            .sortedWith(
                compareByDescending<Map.Entry<Network, NetworkCapabilities>> {
                    it.value.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                }.thenBy { rank(it.value) }
            )
            .firstOrNull()?.key
    }

    private fun report(listener: InterfaceUpdateListener) {
        try {
            val n = best()
            if (n == null) {
                if (lastReported != "") {
                    lastReported = ""
                    listener.updateDefaultInterface("", -1, false, false)
                }
                return
            }
            val name = cm.getLinkProperties(n)?.interfaceName ?: return
            val index = JNetworkInterface.getByName(name)?.index ?: return
            if (lastReported == name) return
            lastReported = name
            val caps = synchronized(lock) { nets[n] }
            val expensive = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) == false
            listener.updateDefaultInterface(name, index, expensive, false)
        } catch (_: Throwable) {
        }
    }

    // ---------- список сетевых интерфейсов ----------

    override fun getInterfaces(): NetworkInterfaceIterator {
        val result = ArrayList<NetworkInterface>()
        val infos = synchronized(lock) { nets.toMap() }
        val all = try {
            Collections.list(JNetworkInterface.getNetworkInterfaces())
        } catch (e: Exception) {
            emptyList()
        }
        for (ni in all) {
            try {
                if (!ni.isUp) continue
                val n = NetworkInterface()
                n.setIndex(ni.index)
                n.setMTU(ni.mtu)
                n.setName(ni.name)
                n.setAddresses(
                    StrIter(ni.interfaceAddresses.map {
                        it.address.hostAddress!!.substringBefore('%') + "/" + it.networkPrefixLength
                    })
                )
                var flags = 1 or 64
                if (ni.isLoopback) flags = flags or 8
                if (ni.isPointToPoint) flags = flags or 16
                if (ni.supportsMulticast()) flags = flags or 4096
                if (!ni.isLoopback && !ni.isPointToPoint) flags = flags or 2
                n.setFlags(flags)

                var type = Libbox.InterfaceTypeOther
                var metered = false
                val dns = ArrayList<String>()
                val gw = ArrayList<String>()
                for ((net, caps) in infos) {
                    val lp = cm.getLinkProperties(net) ?: continue
                    if (lp.interfaceName != ni.name) continue
                    type = when {
                        caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> Libbox.InterfaceTypeWIFI
                        caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> Libbox.InterfaceTypeCellular
                        caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> Libbox.InterfaceTypeEthernet
                        else -> Libbox.InterfaceTypeOther
                    }
                    metered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
                    lp.dnsServers.forEach { d -> d.hostAddress?.let { dns.add(it.substringBefore('%')) } }
                    lp.routes.filter { r -> r.isDefaultRoute }
                        .forEach { r -> r.gateway?.hostAddress?.let { g -> gw.add(g.substringBefore('%')) } }
                }
                n.setType(type)
                n.setMetered(metered)
                n.setDNSServer(StrIter(dns))
                n.setGateway(StrIter(gw))
                result.add(n)
            } catch (_: Throwable) {
            }
        }
        return IfaceIter(result)
    }

    // ---------- то, что на Android не нужно ----------

    override fun underNetworkExtension(): Boolean = false
    override fun includeAllNetworks(): Boolean = false
    override fun readWIFIState(): WIFIState? = null
    override fun clearDNSCache() {}
    override fun sendNotification(n: io.nekohasekai.libbox.Notification) {}
    override fun cancelNotification(id: String, type: Int) {}
    override fun startNeighborMonitor(l: NeighborUpdateListener) {}
    override fun closeNeighborMonitor(l: NeighborUpdateListener) {}
    override fun registerMyInterface(name: String) {}
    override fun usePlatformShell(): Boolean = false
    override fun checkPlatformShell() {}
    override fun tailscaleHostname(): String = ""
    override fun usePlatformBridge(): Boolean = false

    override fun findConnectionOwner(p: Int, sa: String, sp: Int, da: String, dp: Int): ConnectionOwner =
        throw Exception("not supported")

    override fun openShellSession(
        user: PlatformUser, command: String, env: StringIterator, term: String, rows: Int, cols: Int
    ): ShellSession = throw Exception("not supported")

    override fun lookupUser(name: String): PlatformUser = throw Exception("not supported")
    override fun lookupSFTPServer(): String = throw Exception("not supported")
    override fun readSystemSSHHostKey(): String = throw Exception("not supported")
    override fun createBridge(options: BridgeOptions): BridgeSession = throw Exception("not supported")
}

class CoreHandler : CommandServerHandler {
    override fun connectSSHAgent(): Int = throw Exception("not supported")

    override fun getSystemProxyStatus(): SystemProxyStatus {
        val s = SystemProxyStatus()
        s.setAvailable(false)
        s.setEnabled(false)
        return s
    }

    override fun serviceReload() {}
    override fun serviceStop() {
        CoreManager.vpn?.shutdown()
    }

    override fun setSystemProxyEnabled(enabled: Boolean) {}
    override fun triggerNativeCrash() {}
    override fun writeDebugMessage(message: String) {}
}
