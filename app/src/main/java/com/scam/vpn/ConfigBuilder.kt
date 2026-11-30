package com.scam.vpn

import org.json.JSONArray
import org.json.JSONObject

/** Один проверенный сервер: готовый outbound и локальный SOCKS-порт для пинга через ядро. */
class Entry(val raw: String, val tag: String, val outbound: JSONObject, val port: Int)

object ConfigBuilder {

    const val PING_PORT_BASE = 19100

    fun tagOf(raw: String): String = "s" + Integer.toHexString(raw.hashCode())

    private fun obj(vararg p: Pair<String, Any?>): JSONObject {
        val o = JSONObject()
        for ((k, v) in p) o.put(k, v)
        return o
    }

    private fun arr(vararg v: Any): JSONArray {
        val a = JSONArray()
        v.forEach { a.put(it) }
        return a
    }

    /**
     * vpn = true  — конфиг с TUN, весь трафик через выбранный сервер [selected].
     * vpn = false — только локальные SOCKS-входы для пинга через ядро, без TUN.
     */
    fun build(entries: List<Entry>, selected: Entry?, vpn: Boolean): String {
        val root = JSONObject()
        root.put("log", obj("level" to "warn", "timestamp" to true))

        val dnsServers = JSONArray()
        if (vpn) dnsServers.put(obj("type" to "https", "tag" to "dns-remote", "server" to "1.1.1.1", "detour" to "proxy"))
        dnsServers.put(obj("type" to "udp", "tag" to "dns-direct", "server" to "8.8.8.8"))
        root.put(
            "dns", obj(
                "servers" to dnsServers,
                "final" to (if (vpn) "dns-remote" else "dns-direct"),
                "strategy" to "prefer_ipv4"
            )
        )

        val inbounds = JSONArray()
        if (vpn) {
            inbounds.put(
                obj(
                    "type" to "tun", "tag" to "tun-in",
                    "address" to arr("172.19.0.1/30", "fdfe:dcba:9876::1/126"),
                    "mtu" to 9000,
                    "auto_route" to true,
                    "strict_route" to false,
                    "stack" to "mixed"
                )
            )
        }
        for (e in entries) {
            inbounds.put(
                obj(
                    "type" to "socks", "tag" to "in-" + e.tag,
                    "listen" to "127.0.0.1", "listen_port" to e.port
                )
            )
        }
        root.put("inbounds", inbounds)

        val outbounds = JSONArray()
        if (vpn && selected != null) {
            val p = JSONObject(selected.outbound.toString())
            p.put("tag", "proxy")
            outbounds.put(p)
        }
        for (e in entries) outbounds.put(JSONObject(e.outbound.toString()))
        outbounds.put(obj("type" to "direct", "tag" to "direct"))
        root.put("outbounds", outbounds)

        val rules = JSONArray()
        for (e in entries) rules.put(obj("inbound" to arr("in-" + e.tag), "outbound" to e.tag))
        if (vpn) {
            rules.put(obj("action" to "sniff"))
            rules.put(obj("protocol" to "dns", "action" to "hijack-dns"))
            rules.put(obj("ip_is_private" to true, "outbound" to "direct"))
        }
        root.put(
            "route", obj(
                "rules" to rules,
                "final" to (if (vpn) "proxy" else "direct"),
                "default_domain_resolver" to "dns-direct",
                "auto_detect_interface" to vpn
            )
        )
        return root.toString()
    }
}
