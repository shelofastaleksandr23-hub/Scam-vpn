package com.scam.vpn

import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Slider
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.URL
import kotlin.math.roundToInt

private val Accent = Color(0xFF7C6CF5)
private val Bg = Color(0xFF1C1C1E)
private val Surface = Color(0xFF262629)
private val Good = Color(0xFF4CD08A)
private val Warn = Color(0xFFF2B84B)
private val Bad = Color(0xFFEF6B6B)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val store = Store(this)
        setContent {
            MaterialTheme(
                colorScheme = darkColorScheme(
                    primary = Accent,
                    background = Bg,
                    surface = Surface,
                    onBackground = Color.White,
                    onSurface = Color.White
                )
            ) {
                App(store)
            }
        }
    }
}

@Composable
fun App(store: Store) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val servers = remember { mutableStateListOf<Server>().apply { addAll(store.loadServers()) } }
    var settings by remember { mutableStateOf(store.loadPing()) }
    var screen by remember { mutableStateOf("main") }
    var showAdd by remember { mutableStateOf(false) }

    BackHandler(enabled = screen != "main") { screen = "main" }

    fun setPing(id: String, ms: Int) {
        val i = servers.indexOfFirst { it.id == id }
        if (i >= 0) servers[i] = servers[i].copy(pingMs = ms)
    }

    fun pingOne(sv: Server) {
        scope.launch { setPing(sv.id, PingEngine.ping(sv, settings)) }
    }

    fun addFromText(text: String) {
        scope.launch {
            val t = text.trim()
            val found = try {
                if (t.startsWith("http://") || t.startsWith("https://")) {
                    val body = withContext(Dispatchers.IO) {
                        val c = URL(t).openConnection()
                        c.connectTimeout = 10_000
                        c.readTimeout = 10_000
                        c.getInputStream().bufferedReader().use { it.readText() }
                    }
                    LinkParser.parseSubscription(body)
                } else {
                    LinkParser.parse(t)
                }
            } catch (e: Exception) {
                emptyList()
            }
            val fresh = found.filter { n -> servers.none { it.id == n.id } }
            servers.addAll(fresh)
            store.saveServers(servers.toList())
            Toast.makeText(
                ctx,
                if (fresh.isEmpty()) "Не удалось добавить серверы" else "Добавлено: ${fresh.size}",
                Toast.LENGTH_SHORT
            ).show()
        }
    }

    if (screen == "ping") {
        PingScreen(
            settings = settings,
            onChange = { settings = it; store.savePing(it) },
            onBack = { screen = "main" }
        )
    } else {
        MainScreen(
            servers = servers,
            onPingAll = { servers.toList().forEach { pingOne(it) } },
            onPingOne = { pingOne(it) },
            onDelete = { sv ->
                servers.removeAll { it.id == sv.id }
                store.saveServers(servers.toList())
            },
            onSettings = { screen = "ping" },
            onAdd = { showAdd = true },
            onConnect = {
                Toast.makeText(ctx, "Ядро ещё не подключено — это следующий шаг", Toast.LENGTH_SHORT).show()
            }
        )
    }

    if (showAdd) {
        AddDialog(
            onDismiss = { showAdd = false },
            onAdd = { showAdd = false; addFromText(it) }
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MainScreen(
    servers: List<Server>,
    onPingAll: () -> Unit,
    onPingOne: (Server) -> Unit,
    onDelete: (Server) -> Unit,
    onSettings: () -> Unit,
    onAdd: () -> Unit,
    onConnect: () -> Unit
) {
    Scaffold(
        containerColor = Bg,
        topBar = {
            TopAppBar(
                title = { Text("SCAM VPN", fontWeight = FontWeight.Bold) },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = Bg, titleContentColor = Color.White),
                actions = {
                    IconButton(onClick = onPingAll) { Icon(Icons.Filled.Refresh, "Пинг всех") }
                    IconButton(onClick = onSettings) { Icon(Icons.Filled.Settings, "Настройки пинга") }
                }
            )
        },
        floatingActionButton = {
            FloatingActionButton(onClick = onAdd, containerColor = Accent) {
                Icon(Icons.Filled.Add, "Добавить сервер")
            }
        }
    ) { pad ->
        Column(Modifier.padding(pad).fillMaxSize()) {
            Box(Modifier.fillMaxWidth().padding(vertical = 24.dp), contentAlignment = Alignment.Center) {
                Box(
                    Modifier.size(128.dp)
                        .clip(CircleShape)
                        .clickable { onConnect() }
                        .then(Modifier),
                    contentAlignment = Alignment.Center
                ) {
                    androidx.compose.material3.Surface(
                        shape = CircleShape,
                        color = Surface,
                        border = BorderStroke(3.dp, Accent),
                        modifier = Modifier.fillMaxSize()
                    ) {
                        Box(contentAlignment = Alignment.Center) {
                            Text("Подключить", color = Color.White, fontWeight = FontWeight.SemiBold)
                        }
                    }
                }
            }
            if (servers.isEmpty()) {
                Box(Modifier.fillMaxSize().padding(32.dp), contentAlignment = Alignment.TopCenter) {
                    Text(
                        "Серверов нет. Нажми «+» и вставь ссылку vless://, vmess://, trojan://, ss:// или URL подписки.",
                        color = Color.Gray
                    )
                }
            } else {
                LazyColumn(
                    Modifier.fillMaxSize().padding(horizontal = 16.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    items(servers, key = { it.id }) { sv ->
                        ServerRow(sv, onClick = { onPingOne(sv) }, onDelete = { onDelete(sv) })
                    }
                    item { Spacer(Modifier.height(88.dp)) }
                }
            }
        }
    }
}

@Composable
fun ServerRow(sv: Server, onClick: () -> Unit, onDelete: () -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth().clickable { onClick() },
        shape = RoundedCornerShape(14.dp),
        colors = CardDefaults.cardColors(containerColor = Surface)
    ) {
        Row(Modifier.padding(start = 16.dp, top = 8.dp, bottom = 8.dp, end = 4.dp), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(sv.name, color = Color.White, fontWeight = FontWeight.Medium, maxLines = 1)
                Text("${sv.protocol.label} · ${sv.host}:${sv.port}", color = Color.Gray, fontSize = 12.sp, maxLines = 1)
            }
            val (txt, col) = when {
                sv.pingMs == Server.PING_UNKNOWN -> "—" to Color.Gray
                sv.pingMs == Server.PING_FAILED -> "timeout" to Bad
                sv.pingMs < 200 -> "${sv.pingMs} мс" to Good
                else -> "${sv.pingMs} мс" to Warn
            }
            Text(txt, color = col, fontWeight = FontWeight.SemiBold)
            IconButton(onClick = onDelete) { Icon(Icons.Filled.Delete, "Удалить", tint = Color.Gray) }
        }
    }
}

@Composable
fun AddDialog(onDismiss: () -> Unit, onAdd: (String) -> Unit) {
    var text by remember { mutableStateOf("") }
    val clipboard = LocalClipboardManager.current
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Добавить сервер") },
        text = {
            Column {
                OutlinedTextField(
                    value = text,
                    onValueChange = { text = it },
                    minLines = 3,
                    maxLines = 6,
                    placeholder = { Text("vless://… или URL подписки") },
                    modifier = Modifier.fillMaxWidth()
                )
                TextButton(onClick = { text = clipboard.getText()?.text ?: text }) { Text("Вставить из буфера") }
            }
        },
        confirmButton = { TextButton(onClick = { onAdd(text) }, enabled = text.isNotBlank()) { Text("Добавить") } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Отмена") } }
    )
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PingScreen(settings: PingSettings, onChange: (PingSettings) -> Unit, onBack: () -> Unit) {
    var modeMenu by remember { mutableStateOf(false) }
    Scaffold(
        containerColor = Bg,
        topBar = {
            TopAppBar(
                title = { Text("Пинг", fontSize = 28.sp) },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = Bg, titleContentColor = Color.White),
                navigationIcon = {
                    IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Назад") }
                }
            )
        }
    ) { pad ->
        Column(Modifier.padding(pad).fillMaxSize().verticalScroll(rememberScrollState())) {
            Header("Тип пинга")
            PingType.values().forEach { t ->
                Row(
                    Modifier.fillMaxWidth().clickable { onChange(settings.copy(type = t)) }.padding(horizontal = 16.dp, vertical = 14.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    RadioButton(selected = settings.type == t, onClick = null)
                    Spacer(Modifier.width(16.dp))
                    Text(t.label, color = Color.White, fontSize = 20.sp)
                }
            }

            Spacer(Modifier.height(8.dp))
            Row(
                Modifier.fillMaxWidth().padding(16.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text("Режим (via Proxy)", color = Color.White, fontSize = 20.sp)
                Box {
                    TextButton(onClick = { modeMenu = true }) { Text(settings.mode.label, fontSize = 18.sp) }
                    DropdownMenu(expanded = modeMenu, onDismissRequest = { modeMenu = false }) {
                        PingMode.values().forEach { m ->
                            DropdownMenuItem(text = { Text(m.label) }, onClick = {
                                modeMenu = false
                                onChange(settings.copy(mode = m))
                            })
                        }
                    }
                }
            }
            Hint(
                "Применяется только к режимам пинга через прокси. Берётся лучший результат из 2 выполненных запросов.\n\n" +
                    "Double: запросы отправляются в рамках одной сессии ядра с отключенным Keep-Alive. " +
                    "Второй запрос выполняется быстрее за счёт кэширования DNS.\n\n" +
                    "KeepAlive: запросы отправляются в рамках одной сессии ядра и одного инстанса транспорта. " +
                    "Второй запрос замеряет чистую скорость ответа через уже установленное TLS-соединение."
            )

            Header("Тайм-аут прокси-пинга")
            Slider(
                value = settings.timeoutSec.toFloat(),
                onValueChange = { onChange(settings.copy(timeoutSec = it.roundToInt().coerceIn(5, 15))) },
                valueRange = 5f..15f,
                steps = 9,
                modifier = Modifier.padding(horizontal = 16.dp)
            )
            Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp), horizontalArrangement = Arrangement.SpaceBetween) {
                Text("5 сек", color = Color.White)
                Text("${settings.timeoutSec} сек", color = Accent, fontWeight = FontWeight.Bold)
                Text("15 сек", color = Color.White)
            }

            Spacer(Modifier.height(16.dp))
            Header("Настройки URL-теста")
            OutlinedTextField(
                value = settings.testUrl,
                onValueChange = { onChange(settings.copy(testUrl = it.trim())) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp)
            )
            Hint(
                "Этот параметр позволяет указать URL, используемый для тестов соединения. " +
                    "По умолчанию он установлен на ${PingSettings.DEFAULT_TEST_URL}. " +
                    "Вы можете изменить его в соответствии со своими потребностями, гарантируя, " +
                    "что URL будет надёжным и отзывчивым для точного тестирования."
            )
            TextButton(
                onClick = { onChange(settings.copy(testUrl = PingSettings.DEFAULT_TEST_URL)) },
                modifier = Modifier.padding(horizontal = 8.dp)
            ) { Text("Сбросить URL") }
            Spacer(Modifier.height(24.dp))
        }
    }
}

@Composable
private fun Header(text: String) {
    Text(
        text,
        color = Accent,
        fontWeight = FontWeight.Bold,
        fontSize = 20.sp,
        modifier = Modifier.padding(start = 16.dp, top = 16.dp, bottom = 8.dp)
    )
}

@Composable
private fun Hint(text: String) {
    Text(text, color = Color.Gray, fontSize = 15.sp, modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp))
}
