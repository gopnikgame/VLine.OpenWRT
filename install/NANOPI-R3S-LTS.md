# VPN-маршрутизация на NanoPi R3S LTS

На FriendlyWrt 25.12 пакетная архитектура NanoPi R3S LTS указана в `/etc/apk/arch` как `aarch64_generic`. Общий установщик учитывает это автоматически.

## Установка и обновление по SSH

При обновлении отключите VPN Routing в LuCI. Войдите по SSH как `root` по LAN-адресу NanoPi и выполните

```sh
setup="$(mktemp /tmp/vpn-routing-setup.XXXXXX)" &&
url='https://github.com/gopnikgame/VLine.OpenWRT/releases/latest/download/vpn-routing-setup.sh' &&
if command -v curl >/dev/null 2>&1; then
    curl -q -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 10 --max-time 90 -o "$setup" "$url"
else
    wget -O "$setup" "$url"
fi &&
sh "$setup"
```

Скрипт сохранит настройки перед изменением пакетов и напечатает путь к резервной копии.

## Установка с компьютера

Скачайте установщик `vpn-routing-setup.sh` и архив, имя которого заканчивается на `-apk-aarch64_generic.tar.gz`, из одного выпуска. Передайте оба файла в `/tmp` и запустите скрипт на роутере. [Готовые сборки](https://github.com/gopnikgame/VLine.OpenWRT/releases/latest)

```sh
sh /tmp/vpn-routing-setup.sh
```

## Проверка

Откройте **Сеть → VPN-маршрутизация**. Для новой установки добавьте подписку и выберите сервер. При запросе о ядре сравните `uname -r` и наличие `nft_tproxy.ko` и `nft_fib_inet.ko` в каталоге модулей запущенного ядра. В образе FriendlyWrt 25.12.5 от 13 октября 2026 года эти файлы относятся к ядру 6.1.141, а записи базы APK показывают 6.12.94. [Образ FriendlyWrt](https://github.com/friendlyarm/Actions-FriendlyWrt/releases/tag/FriendlyWrt-2026-10-13)
