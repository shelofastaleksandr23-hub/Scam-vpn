package com.scam.vpn

import android.content.Context
import android.os.Build
import io.nekohasekai.libbox.CommandServer
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.OverrideOptions
import io.nekohasekai.libbox.SetupOptions
import org.json.JSONObject
import java.io.File

/** Состояние подключения, которое показывает интерфейс. */
object VpnState {
    @Volatile var state = "off"   // off | wait | on | error
    @Volatile var msg = ""
    @Volatile var since = 0L
    @Volatile var listener: ((String) -> Unit)? = null

    fun json(): String = JSONObject().put("state", state).put("msg", msg).put("since", since).toString()

    fun set(s: String, m: String = "") {
        state = s
        msg = m
        if (s == "on") since = System.currentTimeMillis()
        listener?.invoke(json())
    }
}

/** Владеет ядром sing-box (libbox): запускает, перезапускает и останавливает его. */
object CoreManager {
    @Volatile var vpn: ScamVpnService? = null

    private val lock = Any()
    private var server: CommandServer? = null
    private var inited = false

    /** "none" | "ping" | "vpn" */
    @Volatile var mode = "none"

    /** Порты пинга серверов, входящих в текущий запущенный конфиг: raw -> порт. */
    @Volatile var activePorts: Map<String, Int> = emptyMap()

    private class Checked(val entry: Entry?, val error: String?)

    private val cache = HashMap<String, Checked>()

    private fun ensure(ctx: Context) {
        if (inited) return
        val app = ctx.applicationContext
        val base = app.filesDir.absolutePath
        val work = File(app.filesDir, "work").apply { mkdirs() }.absolutePath
        val opts = SetupOptions()
        opts.setBasePath(base)
        opts.setWorkingPath(work)
        opts.setTempPath(app.cacheDir.absolutePath)
        opts.setFixAndroidStack(Build.VERSION.SDK_INT in 26..28)
        opts.setLogMaxLines(500)
        opts.setDebug(false)
        opts.setCrashReportSource("ScamVPN")
        opts.setAppVersion("0.2.0")
        opts.setAppMarketingVersion("0.2.0")
        Libbox.setup(opts)
        server = Libbox.newCommandServer(CoreHandler(), Platform(app))
        inited = true
    }

    /** Превращает ссылку в проверенный сервер. Ошибку возвращает текстом. */
    private fun check(ctx: Context, raw: String, index: Int): Checked {
        cache[raw]?.let { c ->
            // порт зависит от позиции в списке, поэтому пересоздаём запись
            return if (c.entry != null) Checked(Entry(raw, c.entry.tag, c.entry.outbound, ConfigBuilder.PING_PORT_BASE + index), null) else c
        }
        val tag = ConfigBuilder.tagOf(raw)
        val result = try {
            val ob = LinkConfig.outbound(raw, tag)
            val e = Entry(raw, tag, ob, ConfigBuilder.PING_PORT_BASE + index)
            Libbox.checkConfig(ConfigBuilder.build(listOf(e), null, false))
            Checked(e, null)
        } catch (t: LinkConfig.Unsupported) {
            Checked(null, t.message ?: "Не поддерживается")
        } catch (t: Throwable) {
            Checked(null, t.message ?: t.toString())
        }
        cache[raw] = result
        return result
    }

    /** Возвращает проверенные серверы и (отдельно) причину отказа для каждого непроверенного. */
    fun checkAll(ctx: Context, raws: List<String>): Pair<List<Entry>, Map<String, String>> = synchronized(lock) {
        ensure(ctx)
        val ok = ArrayList<Entry>()
        val bad = HashMap<String, String>()
        for (raw in raws.distinct()) {
            val c = check(ctx, raw, ok.size)
            if (c.entry != null) ok.add(c.entry) else bad[raw] = c.error ?: "Ошибка"
        }
        ok to bad
    }

    private fun run(ctx: Context, config: String): String? {
        return try {
            ensure(ctx)
            val ov = OverrideOptions()
            ov.setIncludePackage(StrIter(emptyList()))
            ov.setExcludePackage(StrIter(emptyList()))
            server!!.startOrReloadService(config, ov)
            null
        } catch (t: Throwable) {
            t.message ?: t.toString()
        }
    }

    /** Запускает VPN: ядро с TUN и выбранным сервером. Возвращает текст ошибки или null. */
    fun startVpn(ctx: Context, selectedRaw: String, allRaws: List<String>): String? = synchronized(lock) {
        val raws = (listOf(selectedRaw) + allRaws).distinct()
        val (ok, bad) = checkAll(ctx, raws)
        val sel = ok.firstOrNull { it.raw == selectedRaw }
            ?: return@synchronized (bad[selectedRaw] ?: "Сервер не поддерживается")
        val err = run(ctx, ConfigBuilder.build(ok, sel, true))
        if (err == null) {
            mode = "vpn"
            activePorts = ok.associate { it.raw to it.port }
        }
        err
    }

    /** Запускает ядро без VPN, только для пинга через серверы. */
    fun startPing(ctx: Context, entries: List<Entry>): String? = synchronized(lock) {
        val err = run(ctx, ConfigBuilder.build(entries, null, false))
        if (err == null) {
            mode = "ping"
            activePorts = entries.associate { it.raw to it.port }
        }
        err
    }

    /** Останавливает ядро, только если оно сейчас работает в режиме [only]. */
    fun stop(only: String? = null) = synchronized(lock) {
        if (only != null && mode != only) return@synchronized
        try {
            server?.closeService()
        } catch (_: Throwable) {
        }
        mode = "none"
        activePorts = emptyMap()
    }
}
