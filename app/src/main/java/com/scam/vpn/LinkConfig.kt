package com.scam.vpn

import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.net.URLDecoder

/** Превращает ссылки vless:// vmess:// trojan:// ss:// hy2:// в outbound-объект sing-box. */
object LinkConfig {

    class Unsupported(msg: String) : Exception(msg)

    fun outbound(raw: String, tag: String): JSONObject {
        val link = raw.trim()
        return when {
            link.startsWith("vless://") -> vless(link, tag)
            link.startsWith("vmess://") -> vmess(link, tag)
            link.startsWith("trojan://") -> trojan(link, tag)
            link.startsWith("ss://") -> shadowsocks(link, tag)
            link.startsWith("hy2://") || link.startsWith("hysteria2://") -> hysteria2(link, tag)
            else -> throw Unsupported("Неизвестный протокол")
        }
    }

    // ---------- разбор URL вручную (ссылки часто содержат лишние символы) ----------

    private class Url(
        val user: String,
        val host: String,
        val port: Int,
        val q: Map<String, String>,
        val name: String
    )

    private fun dec(s: String): String = try {
        URLDecoder.decode(s.replace("+", "%2B"), "UTF-8")
    } catch (e: Exception) {
        s
    }

    private fun parseUrl(raw: String): Url {
        val i = raw.indexOf("://")
        if (i < 0) throw Unsupported("Некорректная ссылка")
        var rest = raw.substring(i + 3)
        var name = ""
        val h = rest.indexOf('#')
        if (h >= 0) {
            name = dec(rest.substring(h + 1))
            rest = rest.substring(0, h)
        }
        var query = ""
        val qi = rest.indexOf('?')
        if (qi >= 0) {
            query = rest.substring(qi + 1)
            rest = rest.substring(0, qi)
        }
        rest = rest.trimEnd('/')
        val at = rest.lastIndexOf('@')
        val user = if (at >= 0) dec(rest.substring(0, at)) else ""
        val hp = if (at >= 0) rest.substring(at + 1) else rest
        val host: String
        val port: Int
        if (hp.startsWith("[")) {
            val e = hp.indexOf(']')
            host = hp.substring(1, e)
            port = hp.substring(e + 1).trimStart(':').toIntOrNull() ?: 0
        } else {
            val c = hp.lastIndexOf(':')
            if (c < 0) throw Unsupported("В ссылке нет порта")
            host = hp.substring(0, c)
            port = hp.substring(c + 1).toIntOrNull() ?: 0
        }
        if (host.isBlank() || port !in 1..65535) throw Unsupported("Некорректный адрес или порт")
        val q = HashMap<String, String>()
        if (query.isNotEmpty()) {
            for (part in query.split('&')) {
                if (part.isEmpty()) continue
                val eq = part.indexOf('=')
                if (eq < 0) q[part] = "" else q[part.substring(0, eq)] = dec(part.substring(eq + 1))
            }
        }
        return Url(user, host, port, q, name)
    }

    private fun b64(s: String): String {
        var t = s.trim().replace('-', '+').replace('_', '/')
        while (t.length % 4 != 0) t += "="
        return String(Base64.decode(t, Base64.DEFAULT), Charsets.UTF_8)
    }

    private fun strList(s: String): JSONArray {
        val a = JSONArray()
        s.split(',').map { it.trim() }.filter { it.isNotEmpty() }.forEach { a.put(it) }
        return a
    }

    // ---------- транспорт и TLS ----------

    private fun transport(type: String?, host: String?, path: String?, service: String?): JSONObject? {
        val p = path?.takeIf { it.isNotBlank() }
        return when (type?.lowercase()) {
            null, "", "tcp", "raw" -> null
            "ws" -> {
                val o = JSONObject().put("type", "ws")
                var pp = p ?: "/"
                val m = Regex("[?&]ed=(\\d+)").find(pp)
                if (m != null) {
                    o.put("max_early_data", m.groupValues[1].toInt())
                    o.put("early_data_header_name", "Sec-WebSocket-Protocol")
                    pp = pp.replace(m.value, "").trimEnd('?', '&')
                    if (pp.isEmpty()) pp = "/"
                }
                o.put("path", pp)
                if (!host.isNullOrBlank()) o.put("headers", JSONObject().put("Host", host))
                o
            }
            "grpc" -> JSONObject().put("type", "grpc").put("service_name", service ?: p ?: "")
            "http", "h2" -> {
                val o = JSONObject().put("type", "http")
                if (!host.isNullOrBlank()) o.put("host", strList(host))
                o.put("path", p ?: "/")
                o
            }
            "httpupgrade" -> {
                val o = JSONObject().put("type", "httpupgrade").put("path", p ?: "/")
                if (!host.isNullOrBlank()) o.put("host", host)
                o
            }
            else -> throw Unsupported("Транспорт «$type» не поддерживается")
        }
    }

    private fun tls(
        enabled: Boolean, sni: String?, fp: String?, alpn: String?, insecure: Boolean,
        reality: Boolean, pbk: String?, sid: String?, fallbackHost: String?
    ): JSONObject? {
        if (!enabled && !reality) return null
        val o = JSONObject().put("enabled", true)
        val name = sni?.takeIf { it.isNotBlank() } ?: fallbackHost?.takeIf { it.isNotBlank() }
        if (name != null) o.put("server_name", name)
        if (insecure) o.put("insecure", true)
        if (!alpn.isNullOrBlank()) o.put("alpn", strList(alpn))
        val finger = fp?.takeIf { it.isNotBlank() && it != "none" } ?: if (reality) "chrome" else null
        if (finger != null) o.put("utls", JSONObject().put("enabled", true).put("fingerprint", finger))
        if (reality) {
            if (pbk.isNullOrBlank()) throw Unsupported("Reality: нет публичного ключа (pbk)")
            o.put("reality", JSONObject().put("enabled", true).put("public_key", pbk).put("short_id", sid ?: ""))
        }
        return o
    }

    private fun truthy(s: String?) = s == "1" || s.equals("true", true)

    // ---------- протоколы ----------

    private fun vless(link: String, tag: String): JSONObject {
        val u = parseUrl(link)
        if (u.user.isBlank()) throw Unsupported("VLESS: нет UUID")
        val enc = u.q["encryption"]
        if (!enc.isNullOrBlank() && enc != "none") throw Unsupported("VLESS encryption «$enc» не поддерживается")
        val security = u.q["security"]?.lowercase()
        val reality = security == "reality"
        val o = JSONObject()
            .put("type", "vless").put("tag", tag)
            .put("server", u.host).put("server_port", u.port)
            .put("uuid", u.user)
            .put("packet_encoding", "xudp")
        u.q["flow"]?.takeIf { it.isNotBlank() }?.let { o.put("flow", it) }
        val host = u.q["host"]
        tls(
            security == "tls" || reality, u.q["sni"] ?: u.q["peer"], u.q["fp"], u.q["alpn"],
            truthy(u.q["allowInsecure"]) || truthy(u.q["insecure"]),
            reality, u.q["pbk"], u.q["sid"], host
        )?.let { o.put("tls", it) }
        transport(u.q["type"], host, u.q["path"], u.q["serviceName"])?.let { o.put("transport", it) }
        return o
    }

    private fun vmess(link: String, tag: String): JSONObject {
        val j = JSONObject(b64(link.removePrefix("vmess://")))
        val host = j.optString("add")
        val port = j.optString("port").toIntOrNull() ?: 0
        val id = j.optString("id")
        if (host.isBlank() || port !in 1..65535 || id.isBlank()) throw Unsupported("VMess: неполные данные")
        val o = JSONObject()
            .put("type", "vmess").put("tag", tag)
            .put("server", host).put("server_port", port)
            .put("uuid", id)
            .put("security", j.optString("scy").ifBlank { "auto" })
            .put("alter_id", j.optString("aid").toIntOrNull() ?: 0)
            .put("packet_encoding", "xudp")
        val net = j.optString("net")
        val hh = j.optString("host")
        tls(
            j.optString("tls").equals("tls", true), j.optString("sni"), j.optString("fp"), j.optString("alpn"),
            truthy(j.optString("allowInsecure")), false, null, null, hh
        )?.let { o.put("tls", it) }
        val netNorm = if (net == "kcp" || net == "quic") throw Unsupported("Транспорт «$net» не поддерживается") else net
        transport(netNorm, hh, j.optString("path"), j.optString("path"))?.let { o.put("transport", it) }
        return o
    }

    private fun trojan(link: String, tag: String): JSONObject {
        val u = parseUrl(link)
        if (u.user.isBlank()) throw Unsupported("Trojan: нет пароля")
        val security = u.q["security"]?.lowercase()
        val o = JSONObject()
            .put("type", "trojan").put("tag", tag)
            .put("server", u.host).put("server_port", u.port)
            .put("password", u.user)
        val host = u.q["host"]
        val reality = security == "reality"
        tls(
            security != "none", u.q["sni"] ?: u.q["peer"], u.q["fp"], u.q["alpn"],
            truthy(u.q["allowInsecure"]) || truthy(u.q["insecure"]),
            reality, u.q["pbk"], u.q["sid"], host
        )?.let { o.put("tls", it) }
        transport(u.q["type"], host, u.q["path"], u.q["serviceName"])?.let { o.put("transport", it) }
        return o
    }

    private fun shadowsocks(link: String, tag: String): JSONObject {
        var body = link.removePrefix("ss://")
        val h = body.indexOf('#')
        if (h >= 0) body = body.substring(0, h)
        var query = ""
        val q = body.indexOf('?')
        if (q >= 0) {
            query = body.substring(q + 1)
            body = body.substring(0, q)
        }
        if (query.contains("plugin=")) throw Unsupported("Shadowsocks с plugin не поддерживается")
        body = body.trimEnd('/')
        val userInfo: String
        val hostPort: String
        if (body.contains('@')) {
            userInfo = body.substringBeforeLast('@')
            hostPort = body.substringAfterLast('@')
        } else {
            val d = b64(body)
            userInfo = d.substringBeforeLast('@')
            hostPort = d.substringAfterLast('@')
        }
        val creds = if (userInfo.contains(':')) dec(userInfo) else b64(userInfo)
        val method = creds.substringBefore(':')
        val password = creds.substringAfter(':')
        val host = hostPort.substringBeforeLast(':').trim('[', ']')
        val port = hostPort.substringAfterLast(':').toIntOrNull() ?: 0
        if (method.isBlank() || host.isBlank() || port !in 1..65535) throw Unsupported("Shadowsocks: неполные данные")
        return JSONObject()
            .put("type", "shadowsocks").put("tag", tag)
            .put("server", host).put("server_port", port)
            .put("method", method).put("password", password)
    }

    private fun hysteria2(link: String, tag: String): JSONObject {
        val u = parseUrl(link)
        val o = JSONObject()
            .put("type", "hysteria2").put("tag", tag)
            .put("server", u.host).put("server_port", u.port)
            .put("password", u.user)
        val t = JSONObject().put("enabled", true)
        u.q["sni"]?.takeIf { it.isNotBlank() }?.let { t.put("server_name", it) }
        if (truthy(u.q["insecure"])) t.put("insecure", true)
        u.q["alpn"]?.takeIf { it.isNotBlank() }?.let { t.put("alpn", strList(it)) }
        o.put("tls", t)
        val obfs = u.q["obfs"]
        if (!obfs.isNullOrBlank()) {
            o.put("obfs", JSONObject().put("type", obfs).put("password", u.q["obfs-password"] ?: ""))
        }
        return o
    }
}
