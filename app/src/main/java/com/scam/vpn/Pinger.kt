package com.scam.vpn

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

class PingSettings(val type: String, val mode: String, val timeoutSec: Int, val url: String) {
    companion object {
        fun from(json: String): PingSettings {
            val o = JSONObject(json)
            return PingSettings(
                o.optString("type", "GET"),
                o.optString("mode", "KeepAlive"),
                o.optInt("t", 5).coerceIn(5, 15),
                o.optString("url").ifBlank { "https://www.gstatic.com/generate_204" }
            )
        }
    }
}

/** Пинг серверов: TCP, ICMP и HTTP через прокси ядра (GET/HEAD, режимы KeepAlive/Double). */
object Pinger {

    const val FAIL = -1

    @Volatile var lastError: String = ""
    @Volatile var detail: String = ""

    /** Результат отдаётся по мере готовности: [onResult] (id, мс или FAIL). */
    fun run(
        ctx: android.content.Context,
        items: List<Pair<String, String>>,   // id, raw
        st: PingSettings,
        onResult: (String, Int) -> Unit
    ) {
        lastError = ""
        detail = ""
        val viaProxy = st.type == "GET" || st.type == "HEAD"
        var ports: Map<String, Int> = emptyMap()
        var startedHere = false

        if (viaProxy) {
            val vpnOn = CoreManager.mode == "vpn" && VpnState.state == "on"
            if (vpnOn) {
                ports = CoreManager.activePorts
            } else {
                val (ok, bad) = CoreManager.checkAll(ctx, items.map { it.second })
                val err = if (ok.isEmpty()) "нет подходящих серверов: " + (bad.values.firstOrNull() ?: "?")
                          else CoreManager.startPing(ctx, ok)
                if (err != null) {
                    lastError = err
                    items.forEach { onResult(it.first, FAIL) }
                    return
                }
                startedHere = true
                ports = CoreManager.activePorts
            }
        }

        try {
            val sem = Semaphore(8)
            runBlocking {
                items.map { (id, raw) ->
                    async(Dispatchers.IO) {
                        sem.withPermit {
                            val ms = try {
                                one(raw, ports[raw], st)
                            } catch (t: Throwable) {
                                FAIL
                            }
                            onResult(id, ms)
                        }
                    }
                }.awaitAll()
            }
        } finally {
            if (startedHere) CoreManager.stop("ping")
        }
    }

    private fun hostPort(raw: String): Pair<String, Int>? {
        val tag = ConfigBuilder.tagOf(raw)
        return try {
            val o = LinkConfig.outbound(raw, tag)
            o.getString("server") to o.getInt("server_port")
        } catch (t: Throwable) {
            null
        }
    }

    private fun one(raw: String, port: Int?, st: PingSettings): Int {
        val timeoutMs = st.timeoutSec * 1000
        return when (st.type) {
            "TCP" -> {
                val (h, p) = hostPort(raw) ?: return FAIL
                tcp(h, p, timeoutMs)
            }
            "ICMP" -> {
                val (h, _) = hostPort(raw) ?: return FAIL
                icmp(h, st.timeoutSec)
            }
            else -> {
                if (port == null) return FAIL
                viaSocks(port, st.url, st.type == "HEAD", st.mode == "KeepAlive", timeoutMs)
            }
        }
    }

    // ---------- TCP ----------

    private fun tcp(host: String, port: Int, timeoutMs: Int): Int {
        val addr = InetAddress.getByName(host)
        val t0 = System.nanoTime()
        Socket().use { it.connect(InetSocketAddress(addr, port), timeoutMs) }
        return ms(t0)
    }

    // ---------- ICMP ----------

    private fun icmp(host: String, timeoutSec: Int): Int {
        try {
            val p = ProcessBuilder("/system/bin/ping", "-c", "1", "-W", timeoutSec.toString(), host)
                .redirectErrorStream(true).start()
            val out = p.inputStream.bufferedReader().readText()
            p.waitFor(timeoutSec + 2L, java.util.concurrent.TimeUnit.SECONDS)
            p.destroy()
            val m = Regex("time[=<]([0-9.]+)\\s*ms").find(out) ?: return FAIL
            return m.groupValues[1].toDouble().toInt().coerceAtLeast(1)
        } catch (e: Exception) {
            // запасной вариант, если ping недоступен
            val addr = InetAddress.getByName(host)
            val t0 = System.nanoTime()
            return if (addr.isReachable(timeoutSec * 1000)) ms(t0) else FAIL
        }
    }

    // ---------- HTTP через SOCKS-вход ядра ----------

    private fun viaSocks(port: Int, urlStr: String, head: Boolean, keepAlive: Boolean, timeoutMs: Int): Int {
        val u = URL(urlStr)
        val https = u.protocol == "https"
        val host = u.host
        val p = if (u.port > 0) u.port else if (https) 443 else 80
        val path = u.file.ifEmpty { "/" }

        val times = ArrayList<Int>()
        if (keepAlive) {
            // одно соединение, два запроса: второй показывает чистую скорость ответа
            times.addAll(connection(port, host, p, https, path, head, 2, true, timeoutMs))
        } else {
            // Double: два отдельных соединения без keep-alive
            repeat(2) { times.addAll(connection(port, host, p, https, path, head, 1, false, timeoutMs)) }
        }
        return times.filter { it >= 0 }.minOrNull() ?: FAIL
    }

    private fun connection(
        port: Int, host: String, p: Int, https: Boolean, path: String,
        head: Boolean, requests: Int, keep: Boolean, timeoutMs: Int
    ): List<Int> {
        val res = ArrayList<Int>()
        val t0 = System.nanoTime()
        val raw = Socket()
        var stage = "connect"
        try {
            raw.connect(InetSocketAddress("127.0.0.1", port), timeoutMs)
            raw.soTimeout = timeoutMs
            raw.tcpNoDelay = true
            val out = raw.getOutputStream()
            val inp = raw.getInputStream()

            stage = "socks-hello"
            out.write(byteArrayOf(5, 1, 0)); out.flush()
            val g = readFully(inp, 2)
            if (g[0].toInt() != 5 || g[1].toInt() != 0) { if (detail.isEmpty()) detail = "socks-hello bad reply"; return listOf(FAIL) }
            stage = "socks-connect"
            val hb = host.toByteArray()
            val req = ByteArray(7 + hb.size)
            req[0] = 5; req[1] = 1; req[2] = 0; req[3] = 3; req[4] = hb.size.toByte()
            System.arraycopy(hb, 0, req, 5, hb.size)
            req[5 + hb.size] = (p shr 8).toByte()
            req[6 + hb.size] = p.toByte()
            out.write(req); out.flush()
            val r = readFully(inp, 4)
            if (r[1].toInt() != 0) { if (detail.isEmpty()) detail = "socks-connect code=" + r[1].toInt() + " (сервер не пропустил)"; return listOf(FAIL) }
            when (r[3].toInt()) {
                1 -> readFully(inp, 6)
                4 -> readFully(inp, 18)
                3 -> readFully(inp, (readFully(inp, 1)[0].toInt() and 0xff) + 2)
            }

            var sock: Socket = raw
            stage = "tls"
            if (https) {
                val s = (SSLSocketFactory.getDefault() as SSLSocketFactory).createSocket(raw, host, p, true) as SSLSocket
                s.soTimeout = timeoutMs
                s.startHandshake()
                sock = s
            }
            val o2 = sock.getOutputStream()
            val i2 = BufferedInputStream(sock.getInputStream())
            stage = "http"
            for (i in 0 until requests) {
                val ts = if (i == 0) t0 else System.nanoTime()
                val last = i == requests - 1
                val line = (if (head) "HEAD" else "GET") + " $path HTTP/1.1\r\nHost: $host\r\n" +
                    "User-Agent: Mozilla/5.0\r\nAccept: */*\r\n" +
                    "Connection: " + (if (keep && !last) "keep-alive" else "close") + "\r\n\r\n"
                o2.write(line.toByteArray()); o2.flush()
                val headers = readHeaders(i2) ?: run { res.add(FAIL); return res }
                res.add(ms(ts))
                if (!head && !drainBody(headers, i2)) break
            }
        } catch (e: Exception) {
            if (res.isEmpty()) res.add(FAIL)
            if (detail.isEmpty()) detail = stage + ": " + e.javaClass.simpleName + " " + (e.message ?: "").take(80)
        } finally {
            runCatching { raw.close() }
        }
        return res
    }

    private fun readFully(i: InputStream, n: Int): ByteArray {
        val b = ByteArray(n)
        var off = 0
        while (off < n) {
            val r = i.read(b, off, n - off)
            if (r < 0) throw java.io.IOException("eof")
            off += r
        }
        return b
    }

    private fun readHeaders(i: InputStream): String? {
        val sb = StringBuilder()
        while (sb.length < 16384) {
            val c = i.read()
            if (c < 0) return null
            sb.append(c.toChar())
            if (sb.endsWith("\r\n\r\n")) {
                return if (sb.startsWith("HTTP/")) sb.toString() else null
            }
        }
        return null
    }

    /** Дочитывает тело ответа GET. Возвращает false, если соединение нельзя использовать дальше. */
    private fun drainBody(headers: String, i: InputStream): Boolean {
        val code = headers.substringAfter(' ').substringBefore(' ').toIntOrNull() ?: return false
        if (code == 204 || code == 304 || code in 100..199) return true
        val len = Regex("(?i)content-length:\\s*(\\d+)").find(headers)?.groupValues?.get(1)?.toLongOrNull()
            ?: return false
        var left = len
        val buf = ByteArray(4096)
        while (left > 0) {
            val r = i.read(buf, 0, minOf(buf.size.toLong(), left).toInt())
            if (r < 0) return false
            left -= r
        }
        return true
    }

    private fun ms(t0: Long): Int = ((System.nanoTime() - t0) / 1_000_000).toInt().coerceAtLeast(1)
}
