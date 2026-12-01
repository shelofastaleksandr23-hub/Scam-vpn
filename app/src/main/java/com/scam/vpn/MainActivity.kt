package com.scam.vpn

import android.Manifest
import android.app.Activity
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.webkit.JavascriptInterface
import android.webkit.WebView
import android.webkit.WebViewClient
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import kotlin.concurrent.thread

/** Весь интерфейс — HTML из assets/index.html; кнопки зовут нативный код через мост Native. */
class MainActivity : Activity() {

    companion object {
        private const val REQ_VPN = 100
        private const val REQ_NOTIF = 101
    }

    private lateinit var web: WebView
    private var pendingSelected = ""
    private var pendingAll = "[]"

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.statusBarColor = Color.BLACK
        window.navigationBarColor = Color.BLACK

        web = WebView(this)
        web.setBackgroundColor(Color.BLACK)
        web.settings.javaScriptEnabled = true
        web.settings.domStorageEnabled = true
        web.overScrollMode = WebView.OVER_SCROLL_NEVER
        web.addJavascriptInterface(Bridge(), "Native")
        web.webViewClient = WebViewClient()
        setContentView(web)
        web.loadUrl("file:///android_asset/index.html")

        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQ_NOTIF)
        }
    }

    override fun onResume() {
        super.onResume()
        VpnState.listener = { json -> emit("state", json) }
    }

    override fun onPause() {
        VpnState.listener = null
        super.onPause()
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        web.evaluateJavascript("window.onBack && window.onBack()") { r ->
            if (r != "true") runOnUiThread { moveTaskToBack(true) }
        }
    }

    private fun emit(type: String, json: String) {
        runOnUiThread {
            web.evaluateJavascript("window.onNative && window.onNative(${JSONObject.quote(type)}, $json)", null)
        }
    }

    private fun startVpn() {
        val i = Intent(this, ScamVpnService::class.java)
            .setAction(ScamVpnService.ACTION_START)
            .putExtra(ScamVpnService.EXTRA_SELECTED, pendingSelected)
            .putExtra(ScamVpnService.EXTRA_ALL, pendingAll)
        startForegroundService(i)
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_VPN) {
            if (resultCode == RESULT_OK) startVpn() else VpnState.set("off", "Разрешение VPN не выдано")
        }
    }

    private fun looksLikeLinks(t: String): Boolean {
        val re = Regex("(?m)^\\s*(vless|vmess|trojan|ss|hy2|hysteria2)://")
        if (re.containsMatchIn(t)) return true
        return runCatching {
            val d = String(android.util.Base64.decode(t.trim(), android.util.Base64.URL_SAFE or android.util.Base64.DEFAULT))
            re.containsMatchIn(d)
        }.getOrDefault(false)
    }

    inner class Bridge {

        @JavascriptInterface
        fun version(): String = "0.2.0"

        @JavascriptInterface
        fun getState(): String = VpnState.json()

        @JavascriptInterface
        fun getClipboard(): String {
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            return cm.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(this@MainActivity)?.toString().orEmpty()
        }

        /** selectedRaw — ссылка выбранного сервера, allRaws — JSON-массив всех ссылок. */
        @JavascriptInterface
        fun connect(selectedRaw: String, allRaws: String) {
            runOnUiThread {
                pendingSelected = selectedRaw
                pendingAll = allRaws
                VpnState.set("wait")
                val intent = VpnService.prepare(this@MainActivity)
                if (intent != null) {
                    @Suppress("DEPRECATION")
                    startActivityForResult(intent, REQ_VPN)
                } else {
                    startVpn()
                }
            }
        }

        @JavascriptInterface
        fun disconnect() {
            val svc = CoreManager.vpn
            if (svc != null) svc.shutdown() else VpnState.set("off")
        }

        /** items — JSON [{id, raw}], settings — JSON {type, mode, t, url}. Ответы приходят событием "ping". */
        @JavascriptInterface
        fun pingAll(items: String, settings: String) {
            thread(name = "ping") {
                val list = ArrayList<Pair<String, String>>()
                val a = JSONArray(items)
                for (i in 0 until a.length()) {
                    val o = a.getJSONObject(i)
                    list.add(o.getString("id") to o.getString("raw"))
                }
                val st = PingSettings.from(settings)
                try {
                    Pinger.run(applicationContext, list, st) { id, ms ->
                        emit("ping", JSONObject().put("id", id).put("ms", ms).toString())
                    }
                } catch (t: Throwable) {
                    list.forEach { emit("ping", JSONObject().put("id", it.first).put("ms", -1).toString()) }
                }
            }
        }

        /** Загружает подписку. Ответ — событие "sub" {req, text | err}. */
        @JavascriptInterface
        fun fetchSub(req: String, url: String) {
            thread(name = "sub") {
                val o = JSONObject().put("req", req)
                val hwid = android.provider.Settings.Secure.getString(contentResolver, android.provider.Settings.Secure.ANDROID_ID).orEmpty()
                val agents = listOf("v2rayNG/1.9.0", "Happ/2.7.0", "sing-box/1.14.4", "clash-verge/v1.7.0")
                var fallback = ""
                var lastErr = ""
                for (ua in agents) {
                    try {
                        val c = URL(url.trim()).openConnection() as HttpURLConnection
                        c.connectTimeout = 15000
                        c.readTimeout = 20000
                        c.instanceFollowRedirects = true
                        c.setRequestProperty("User-Agent", ua)
                        c.setRequestProperty("Accept", "*/*")
                        c.setRequestProperty("x-hwid", hwid)
                        c.setRequestProperty("x-device-os", "Android")
                        c.setRequestProperty("x-device-model", Build.MODEL ?: "Android")
                        c.setRequestProperty("x-ver-os", Build.VERSION.RELEASE ?: "")
                        val code = c.responseCode
                        if (code in 200..299) {
                            val text = c.inputStream.bufferedReader().use { it.readText() }
                            if (looksLikeLinks(text)) { o.put("text", text); lastErr = ""; break }
                            if (text.isNotBlank()) fallback = text
                            lastErr = "формат не ссылки"
                        } else {
                            val body = runCatching { c.errorStream?.bufferedReader()?.use { it.readText() } }.getOrNull().orEmpty().take(120)
                            lastErr = "HTTP $code $body"
                        }
                    } catch (t: Throwable) {
                        lastErr = (t.javaClass.simpleName + ": " + (t.message ?: "")).take(160)
                    }
                }
                if (!o.has("text")) o.put("err", lastErr.ifEmpty { "ошибка" } + (if (fallback.isNotEmpty()) " [" + fallback.length + " б: " + fallback.take(50).replace("\n", " ") + "]" else ""))
                emit("sub", o.toString())
            }
        }
    }
}
