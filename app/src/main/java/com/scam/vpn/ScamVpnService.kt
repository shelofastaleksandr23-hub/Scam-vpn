package com.scam.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.IpPrefix
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import io.nekohasekai.libbox.RoutePrefixIterator
import io.nekohasekai.libbox.TunOptions
import org.json.JSONArray
import java.net.InetAddress
import kotlin.concurrent.thread

class ScamVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.scam.vpn.START"
        const val ACTION_STOP = "com.scam.vpn.STOP"
        const val EXTRA_SELECTED = "selected"
        const val EXTRA_ALL = "all"
        private const val CHANNEL = "vpn"
        private const val NOTIF_ID = 1
    }

    private var pfd: ParcelFileDescriptor? = null
    @Volatile private var stopping = false

    override fun onCreate() {
        super.onCreate()
        CoreManager.vpn = this
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            shutdown()
            return START_NOT_STICKY
        }
        showForeground()
        val selected = intent?.getStringExtra(EXTRA_SELECTED).orEmpty()
        val all = ArrayList<String>()
        runCatching {
            val a = JSONArray(intent?.getStringExtra(EXTRA_ALL) ?: "[]")
            for (i in 0 until a.length()) all.add(a.getString(i))
        }
        stopping = false
        VpnState.set("wait")
        thread(name = "vpn-start") {
            val err = CoreManager.startVpn(this, selected, all)
            if (stopping) return@thread
            if (err != null) {
                VpnState.set("error", err)
                shutdown(keepState = true)
            } else {
                VpnState.set("on")
            }
        }
        return START_NOT_STICKY
    }

    private fun showForeground() {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CHANNEL, "VPN", NotificationManager.IMPORTANCE_LOW))
        val open = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val n = Notification.Builder(this, CHANNEL)
            .setContentTitle("SCAM VPN")
            .setContentText("VPN включён")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentIntent(open)
            .setOngoing(true)
            .build()
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIF_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, n)
        }
    }

    /** Вызывается ядром (через Platform.openTun): создаёт виртуальный интерфейс. */
    fun openTun(options: TunOptions): Int {
        if (VpnService.prepare(this) != null) throw Exception("Нет разрешения VPN")
        val b = Builder().setSession("SCAM VPN").setMtu(options.getMTU())

        eachPrefix(options.getInet4Address()) { b.addAddress(it.first, it.second) }
        eachPrefix(options.getInet6Address()) { b.addAddress(it.first, it.second) }

        if (options.getAutoRoute()) {
            val dns = options.getDNSServerAddress()
            while (dns.hasNext()) b.addDnsServer(dns.next())

            var any4 = false
            eachPrefix(options.getInet4RouteAddress()) { b.addRoute(it.first, it.second); any4 = true }
            if (!any4 && options.getInet4Address().hasNext()) b.addRoute("0.0.0.0", 0)

            var any6 = false
            eachPrefix(options.getInet6RouteAddress()) { b.addRoute(it.first, it.second); any6 = true }
            if (!any6 && options.getInet6Address().hasNext()) b.addRoute("::", 0)

            if (Build.VERSION.SDK_INT >= 33) {
                eachPrefix(options.getInet4RouteExcludeAddress()) {
                    b.excludeRoute(IpPrefix(InetAddress.getByName(it.first), it.second))
                }
                eachPrefix(options.getInet6RouteExcludeAddress()) {
                    b.excludeRoute(IpPrefix(InetAddress.getByName(it.first), it.second))
                }
            }
        }

        // Само приложение пускаем мимо VPN: пинг и загрузка подписок идут напрямую,
        // а локальные SOCKS-порты ядра доступны как обычно.
        runCatching { b.addDisallowedApplication(packageName) }
        val ex = options.getExcludePackage()
        while (ex.hasNext()) runCatching { b.addDisallowedApplication(ex.next()) }

        if (Build.VERSION.SDK_INT >= 29) b.setMetered(false)

        val fd = b.establish() ?: throw Exception("Не удалось создать VPN-интерфейс (разрешение отозвано?)")
        pfd = fd
        return fd.fd
    }

    private inline fun eachPrefix(iter: RoutePrefixIterator, block: (Pair<String, Int>) -> Unit) {
        while (iter.hasNext()) {
            val p = iter.next()
            block(p.address() to p.prefix())
        }
    }

    fun shutdown(keepState: Boolean = false) {
        if (stopping) return
        stopping = true
        thread(name = "vpn-stop") {
            CoreManager.stop()
            runCatching { pfd?.close() }
            pfd = null
            if (!keepState) VpnState.set("off")
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    override fun onRevoke() {
        shutdown()
    }

    override fun onDestroy() {
        if (CoreManager.vpn === this) CoreManager.vpn = null
        super.onDestroy()
    }
}
