<p align="center">
  <img src="ui/logo.svg" width="88" alt="Логотип GoRe">
</p>
<h1 align="center">GoRe</h1>
<p align="center">VPN, Cloudflare WARP и Zapret для Windows 10 и 11</p>
<p align="center">
  <a href="https://github.com/tamrazcode/GoRe/releases/download/v0.2.2/GoRe_0.2.2_x64-setup.exe"><strong>Скачать для Windows x64</strong></a>
  · <a href="https://github.com/tamrazcode/GoRe/releases">Все версии</a>
  · <a href="docs/GUIDE.md">Руководство</a>
</p>

![Главная страница GoRe с демонстрационными серверами](docs/home.png)

## Первое подключение

Скачайте и запустите файл **GoRe_0.2.2_x64-setup.exe**. Установщик не имеет сертификата Windows Authenticode. При первом запуске GoRe отдельно загрузит [Zapret от Flowseal](https://github.com/Flowseal/zapret-discord-youtube/releases).

- **VPN.** Вставьте ссылку на сервер или HTTPS-подписку, нажмите «Добавить», выберите сервер и нажмите кнопку питания. Поддерживаются VLESS, Trojan, Shadowsocks и Hysteria2. Для VPN нужна своя подписка или сервер.
- **WARP.** На вкладке WARP создайте профиль или импортируйте файл WireGuard `.conf`. При генерации потребуется принять условия Cloudflare.
- **Zapret.** Выберите стратегию и нажмите «Запустить». Если в Windows уже работает служба zapret, сначала остановите её.

По умолчанию GoRe открывает локальный HTTP/SOCKS5-прокси на `127.0.0.1:20808`. Укажите этот адрес в нужной программе. Чтобы направлять трафик Windows через туннель, выберите **TUN** и подтвердите запрос прав администратора.

## Маршруты

Можно отправить через TUN только браузер или, наоборот, оставить игры и голосовую связь вне туннеля. Выберите процесс из списка, укажите EXE или введите имя программы. Для сайтов доступны домены, IP-адреса и подсети.

![Правила раздельного туннелирования](docs/routes.png)

| Zapret | WARP |
| --- | --- |
| [![Управление стратегиями Flowseal](docs/zapret.png)](docs/zapret.png) | [![Создание и импорт WARP](docs/warp.png)](docs/warp.png) |

На снимках показаны демонстрационные профили. Статус «Ядро запущено» означает, что запущен процесс подключения. Доступность сервера проверяйте отдельно.

[Настройки и диагностика](docs/GUIDE.md) · [Сборка из исходников](docs/GUIDE.md#сборка) · [Планы](docs/ROADMAP.md)
