package com.scam.vpn

enum class Protocol(val label: String) {
    VLESS("VLESS"), VMESS("VMess"), TROJAN("Trojan"), SS("Shadowsocks")
}

data class Server(
    val id: String,
    val name: String,
    val protocol: Protocol,
    val host: String,
    val port: Int,
    val raw: String,
    val pingMs: Int = PING_UNKNOWN
) {
    companion object {
        const val PING_UNKNOWN = -2
        const val PING_FAILED = -1
    }
}

enum class PingType(val label: String) {
    PROXY_GET("via Proxy GET"),
    PROXY_HEAD("via Proxy HEAD"),
    TCP("TCP"),
    ICMP("ICMP")
}

enum class PingMode(val label: String) {
    KEEPALIVE("KeepAlive"),
    DOUBLE("Double")
}

data class PingSettings(
    val type: PingType = PingType.PROXY_GET,
    val mode: PingMode = PingMode.KEEPALIVE,
    val timeoutSec: Int = 5,
    val testUrl: String = DEFAULT_TEST_URL
) {
    companion object {
        const val DEFAULT_TEST_URL = "https://www.gstatic.com/generate_204"
    }
}
