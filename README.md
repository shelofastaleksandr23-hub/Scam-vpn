# SCAM VPN

Android-клиент в духе Happ. Версия 0.1.

## Что есть
- Тёмный интерфейс с фиолетовыми акцентами, иконка — буква S
- Импорт серверов: `vless://`, `vmess://`, `trojan://`, `ss://`, URL подписки (в т.ч. base64)
- Экран «Пинг»: via Proxy GET / HEAD, TCP, ICMP, режим KeepAlive / Double,
  тайм-аут 5–15 сек, URL теста (по умолчанию `https://www.gstatic.com/generate_204`)

## Чего пока нет
- Ядра (sing-box / Xray) и `VpnService`: кнопка «Подключить» пока заглушка.
  Пока ядра нет, пинг «via Proxy» идёт напрямую, а не через сервер.
- ICMP через `InetAddress.isReachable`: без root Android может вместо ICMP использовать TCP.

## Сборка
GitHub Actions (`.github/workflows/build.yml`) собирает debug-APK при каждом push.
Скачать: вкладка Actions → последний запуск → Artifacts → `scam-vpn-debug`.
