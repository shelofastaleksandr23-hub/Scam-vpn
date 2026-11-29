package com.scam.vpn

import android.content.Context

class Store(context: Context) {
    private val p = context.getSharedPreferences("scam_vpn", Context.MODE_PRIVATE)

    fun loadServers(): List<Server> = LinkParser.parse(p.getString("servers", "") ?: "")

    fun saveServers(list: List<Server>) {
        p.edit().putString("servers", list.joinToString("\n") { it.raw }).apply()
    }

    fun loadPing(): PingSettings = PingSettings(
        type = runCatching { PingType.valueOf(p.getString("ping_type", "") ?: "") }
            .getOrDefault(PingType.PROXY_GET),
        mode = runCatching { PingMode.valueOf(p.getString("ping_mode", "") ?: "") }
            .getOrDefault(PingMode.KEEPALIVE),
        timeoutSec = p.getInt("ping_timeout", 5).coerceIn(5, 15),
        testUrl = p.getString("ping_url", null)?.takeIf { it.isNotBlank() }
            ?: PingSettings.DEFAULT_TEST_URL
    )

    fun savePing(s: PingSettings) {
        p.edit()
            .putString("ping_type", s.type.name)
            .putString("ping_mode", s.mode.name)
            .putInt("ping_timeout", s.timeoutSec)
            .putString("ping_url", s.testUrl)
            .apply()
    }
}
