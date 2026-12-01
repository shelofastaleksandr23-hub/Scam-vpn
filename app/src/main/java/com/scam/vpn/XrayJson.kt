package com.scam.vpn

import org.json.JSONArray
import org.json.JSONObject
import java.net.URLEncoder

/** Подписки «для Happ» часто приходят JSON-ом с конфигами Xray. Превращаем их в обычные ссылки. */
object XrayJson {

    private fun enc(s: String) = URLEncoder.encode(s, "UTF-8").replace("+", "%20")

    fun toLinks(text: String): List<String> {
        val t = text.trim()
        val cfgs = ArrayList<JSONObject>()
        try {
            if (t.startsWith("[")) {
                val a = JSONArray(t)
                for (i in 0 until a.length()) a.optJSONObject(i)?.let { cfgs.add(it) }
            } else if (t.startsWith("{")) {
                cfgs.add(JSONObject(t))
            }
        } catch (_: Throwable) {
            return emptyList()
        }
        val out = ArrayList<String>()
        for (c in cfgs) runCatching { one(c)?.let { out.add(it) } }
        return out
    }

    private fun one(c: JSONObject): String? {
        val name = c.optString("remarks").ifBlank { c.optString("ps") }
        val obs = c.optJSONArray("outbounds") ?: return null
        var ob: JSONObject? = null
        for (i in 0 until obs.length()) {
            val o = obs.getJSONObject(i)
            val p = o.optString("protocol")
            if (p in listOf("vless", "vmess", "trojan", "shadowsocks")) {
                if (ob == null || o.optString("tag") == "proxy") ob = o
            }
        }
        ob ?: return null
        val proto = ob.getString("protocol")
        val st = ob.optJSONObject("streamSettings") ?: JSONObject()
        val s = ob.getJSONObject("settings")
        val net = st.optString("network", "tcp")
        val sec = st.optString("security", "none")
        val q = LinkedHashMap<String, String>()
        q["type"] = net
        q["security"] = sec
        when (sec) {
            "reality" -> st.optJSONObject("realitySettings")?.let {
                q["sni"] = it.optString("serverName")
                q["fp"] = it.optString("fingerprint", "chrome")
                q["pbk"] = it.optString("publicKey")
                q["sid"] = it.optString("shortId")
                if (it.optString("spiderX").isNotEmpty()) q["spx"] = it.optString("spiderX")
            }
            "tls" -> st.optJSONObject("tlsSettings")?.let {
                if (it.optString("serverName").isNotEmpty()) q["sni"] = it.optString("serverName")
                if (it.optString("fingerprint").isNotEmpty()) q["fp"] = it.optString("fingerprint")
                it.optJSONArray("alpn")?.let { a ->
                    q["alpn"] = (0 until a.length()).joinToString(",") { i -> a.getString(i) }
                }
            }
        }
        when (net) {
            "ws" -> st.optJSONObject("wsSettings")?.let {
                q["path"] = it.optString("path", "/")
                val h = it.optJSONObject("headers")?.optString("Host").orEmpty()
                if (h.isNotEmpty()) q["host"] = h else if (it.optString("host").isNotEmpty()) q["host"] = it.optString("host")
            }
            "httpupgrade" -> st.optJSONObject("httpupgradeSettings")?.let {
                q["path"] = it.optString("path", "/"); q["host"] = it.optString("host")
            }
            "grpc" -> st.optJSONObject("grpcSettings")?.let { q["serviceName"] = it.optString("serviceName") }
            "xhttp", "splithttp" -> {
                q["type"] = "xhttp"
                (st.optJSONObject("xhttpSettings") ?: st.optJSONObject("splithttpSettings"))?.let {
                    q["path"] = it.optString("path", "/"); q["host"] = it.optString("host")
                }
            }
        }
        val query = q.filter { it.value.isNotEmpty() }.entries.joinToString("&") { it.key + "=" + enc(it.value) }
        val tag = "#" + enc(name.ifBlank { "server" })

        return when (proto) {
            "vless" -> {
                val v = s.getJSONArray("vnext").getJSONObject(0)
                val u = v.getJSONArray("users").getJSONObject(0)
                val extra = StringBuilder()
                if (u.optString("flow").isNotEmpty()) extra.append("&flow=").append(enc(u.getString("flow")))
                "vless://${u.getString("id")}@${v.getString("address")}:${v.getInt("port")}?encryption=none&$query$extra$tag"
            }
            "trojan" -> {
                val v = s.getJSONArray("servers").getJSONObject(0)
                "trojan://${enc(v.getString("password"))}@${v.getString("address")}:${v.getInt("port")}?$query$tag"
            }
            "vmess" -> {
                val v = s.getJSONArray("vnext").getJSONObject(0)
                val u = v.getJSONArray("users").getJSONObject(0)
                val j = JSONObject().put("v", "2").put("ps", name).put("add", v.getString("address"))
                    .put("port", v.getInt("port").toString()).put("id", u.getString("id"))
                    .put("aid", u.optInt("alterId", 0).toString()).put("scy", u.optString("security", "auto"))
                    .put("net", net).put("tls", if (sec == "tls") "tls" else "")
                    .put("sni", q["sni"] ?: "").put("path", q["path"] ?: "").put("host", q["host"] ?: "")
                "vmess://" + android.util.Base64.encodeToString(j.toString().toByteArray(), android.util.Base64.NO_WRAP)
            }
            "shadowsocks" -> {
                val v = s.getJSONArray("servers").getJSONObject(0)
                val ui = android.util.Base64.encodeToString(
                    (v.getString("method") + ":" + v.getString("password")).toByteArray(),
                    android.util.Base64.NO_WRAP or android.util.Base64.NO_PADDING
                )
                "ss://$ui@${v.getString("address")}:${v.getInt("port")}$tag"
            }
            else -> null
        }
    }
}
