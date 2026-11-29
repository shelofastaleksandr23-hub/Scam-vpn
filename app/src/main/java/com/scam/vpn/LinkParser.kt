package com.scam.vpn

import android.util.Base64
import org.json.JSONObject
import java.net.URI
import java.net.URLDecoder

object LinkParser {

    /** Разбирает текст со ссылками (по одной на строке) в список серверов. */
    fun parse(text: String): List<Server> =
        text.lines().map { it.trim() }.filter { it.isNotEmpty() }.mapNotNull { parseOne(it) }

    fun parseOne(link: String): Server? = try {
        when {
            link.startsWith("vless://") -> fromUri(link, Protocol.VLESS)
            link.startsWith("trojan://") -> fromUri(link, Protocol.TROJAN)
            link.startsWith("vmess://") -> vmess(link)
            link.startsWith("ss://") -> shadowsocks(link)
            else -> null
        }
    } catch (e: Exception) {
        null
    }

    /** Содержимое подписки: обычно base64 со ссылками внутри, иногда просто текст. */
    fun parseSubscription(body: String): List<Server> {
        val plain = parse(body)
        if (plain.isNotEmpty()) return plain
        return parse(b64(body.trim()))
    }

    private fun fromUri(link: String, protocol: Protocol): Server? {
        val u = URI(link)
        val host = u.host ?: return null
        if (u.port <= 0) return null
        val name = u.fragment?.takeIf { it.isNotBlank() } ?: "$host:${u.port}"
        return Server(link.hashCode().toString(), name, protocol, host, u.port, link)
    }

    private fun vmess(link: String): Server? {
        val json = JSONObject(b64(link.removePrefix("vmess://")))
        val host = json.optString("add")
        val port = json.optString("port").toIntOrNull() ?: return null
        if (host.isEmpty()) return null
        val name = json.optString("ps").ifBlank { "$host:$port" }
        return Server(link.hashCode().toString(), name, Protocol.VMESS, host, port, link)
    }

    private fun shadowsocks(link: String): Server? {
        var body = link.removePrefix("ss://")
        var name: String? = null
        val hash = body.indexOf('#')
        if (hash >= 0) {
            name = URLDecoder.decode(body.substring(hash + 1), "UTF-8")
            body = body.substring(0, hash)
        }
        val q = body.indexOf('?')
        if (q >= 0) body = body.substring(0, q)

        val hostPort = if (body.contains('@')) {
            body.substringAfterLast('@')
        } else {
            b64(body).substringAfterLast('@')
        }
        val host = hostPort.substringBeforeLast(':').trim('[', ']')
        val port = hostPort.substringAfterLast(':').trim('/').toIntOrNull() ?: return null
        if (host.isEmpty()) return null
        return Server(
            link.hashCode().toString(),
            name?.takeIf { it.isNotBlank() } ?: "$host:$port",
            Protocol.SS, host, port, link
        )
    }

    private fun b64(s: String): String {
        var t = s.trim().replace('-', '+').replace('_', '/')
        while (t.length % 4 != 0) t += "="
        return String(Base64.decode(t, Base64.DEFAULT), Charsets.UTF_8)
    }
}
