package com.scam.vpn

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URL

/**
 * Пинг серверов. Типы как в Happ: via Proxy GET/HEAD, TCP, ICMP.
 *
 * Пока ядро (sing-box/Xray) не подключено, "via Proxy" идёт напрямую.
 * Когда ядро запустится, оно поднимет локальный SOCKS-порт для сервера и
 * его надо передать в [proxyPort]: тогда запросы пойдут через прокси.
 */
object PingEngine {

    /** Локальный SOCKS-порт ядра для проверяемого сервера (null = без прокси). */
    @Volatile
    var proxyPort: Int? = null

    suspend fun ping(server: Server, s: PingSettings): Int = withContext(Dispatchers.IO) {
        try {
            when (s.type) {
                PingType.TCP -> tcp(server, s.timeoutSec)
                PingType.ICMP -> icmp(server, s.timeoutSec)
                PingType.PROXY_GET -> http(s, "GET")
                PingType.PROXY_HEAD -> http(s, "HEAD")
            }
        } catch (e: Exception) {
            Server.PING_FAILED
        }
    }

    private fun tcp(server: Server, timeoutSec: Int): Int {
        val start = System.nanoTime()
        Socket().use { it.connect(InetSocketAddress(server.host, server.port), timeoutSec * 1000) }
        return elapsedMs(start)
    }

    private fun icmp(server: Server, timeoutSec: Int): Int {
        val start = System.nanoTime()
        val ok = InetAddress.getByName(server.host).isReachable(timeoutSec * 1000)
        return if (ok) elapsedMs(start) else Server.PING_FAILED
    }

    /** Два запроса, берём лучший. Double: без keep-alive, KeepAlive: одно соединение. */
    private fun http(s: PingSettings, method: String): Int {
        val keepAlive = s.mode == PingMode.KEEPALIVE
        val results = (1..2).map { request(s, method, keepAlive) }
        val ok = results.filter { it >= 0 }
        return if (ok.isEmpty()) Server.PING_FAILED else ok.min()
    }

    private fun request(s: PingSettings, method: String, keepAlive: Boolean): Int {
        val port = proxyPort
        val url = URL(s.testUrl)
        val conn = (if (port != null) {
            url.openConnection(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", port)))
        } else {
            url.openConnection()
        }) as HttpURLConnection
        return try {
            conn.requestMethod = method
            conn.connectTimeout = s.timeoutSec * 1000
            conn.readTimeout = s.timeoutSec * 1000
            conn.instanceFollowRedirects = false
            conn.useCaches = false
            conn.setRequestProperty("Connection", if (keepAlive) "keep-alive" else "close")
            val start = System.nanoTime()
            val code = conn.responseCode
            // Читаем тело до конца, чтобы соединение вернулось в пул (нужно для KeepAlive)
            runCatching { conn.inputStream.use { it.readBytes() } }
            if (code in 200..399) elapsedMs(start) else Server.PING_FAILED
        } finally {
            if (!keepAlive) conn.disconnect()
        }
    }

    private fun elapsedMs(startNs: Long): Int = ((System.nanoTime() - startNs) / 1_000_000).toInt()
}
