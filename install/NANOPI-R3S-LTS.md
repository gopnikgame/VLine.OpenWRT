# VPN-маршрутизация на NanoPi R3S LTS

Комплект `vpn-routing-openwrt-0.3.17-1-apk-aarch64_generic.zip` содержит приложение LuCI и Xray 26.11.9 для ARM64. Понадобятся FriendlyWrt 25.12 с LuCI и uhttpd, архитектура пакетов `aarch64_generic` и рабочие модули nftables TPROXY и FIB. [Скачать комплект на GitHub](https://github.com/gopnikgame/VLine.OpenWRT/releases/tag/v0.3.17-1)

## 1. Сверьте параметры роутера

Войдите по SSH как `root` по LAN-адресу NanoPi. Сверьте `rockchip/armv8`, выпуск 25.12 и `aarch64_generic`. FriendlyWrt может показывать название OpenWrt в сведениях о системе. Запишите вывод `uname -r`, чтобы при ошибке зависимостей сверить ядро с прошивкой. [Документация FriendlyElec](https://wiki.friendlyelec.com/wiki/index.php/NanoPi_R3S#Install_Software_Packages)

```sh
ubus call system board
apk --print-arch
uname -r
df -h / /tmp
```

На роутере с предыдущей установкой сначала отключите VPN в LuCI. Перед установкой сохраните настройки и перенесите архив на компьютер в защищённое хранилище. Он может содержать учётные данные. При обновлении сохраните также каталог `/etc/vpn-routing` целиком.

```sh
umask 077
sysupgrade -b /tmp/nanopi-before-vpn-routing.tar.gz &&
test -s /tmp/nanopi-before-vpn-routing.tar.gz
```

## 2. Проверьте и установите зависимости

В проверенном образе FriendlyWrt 25.12.5 от 13 октября 2026 года модули TPROXY и FIB уже есть. База APK этого образа указывает `6.12.94`, а файлы модулей находятся в `/lib/modules/6.1.141`. Ориентируйтесь на `uname -r` и файлы для загруженного ядра. Если `test` завершится ошибкой или APK не покажет оба пакета, проверьте комплект модулей для вашей сборки FriendlyWrt у производителя. Модули обычного OpenWrt 25.12 с ядром `6.12.x` к этому ядру не подходят. [Образ FriendlyWrt](https://github.com/friendlyarm/Actions-FriendlyWrt/releases/tag/FriendlyWrt-2026-10-13)

```sh
apk list --installed kmod-nft-tproxy kmod-nft-fib
test -r "/lib/modules/$(uname -r)/nft_tproxy.ko" &&
test -r "/lib/modules/$(uname -r)/nft_fib_inet.ko"
```

Оставьте штатные репозитории FriendlyWrt. Сначала посмотрите план установки. На проверенном образе APK добавил только `dnsproxy`. Если план предлагает заменить ядро или его модули, остановитесь и проверьте источники пакетов.

```sh
apk update &&
apk --simulate add lua luci-base luci-lua-runtime luci-lib-nixio 'curl>=8.4.0' ca-bundle \
    coreutils-timeout 'dnsproxy>=0.75.0' ip-full nftables-json
```

Если план разрешился и не меняет ядро, установите зависимости.

```sh
apk add lua luci-base luci-lua-runtime luci-lib-nixio 'curl>=8.4.0' ca-bundle \
    coreutils-timeout 'dnsproxy>=0.75.0' ip-full nftables-json
```

## 3. Установите два APK

Скачайте ZIP на компьютер и сверьте SHA-256 с опубликованной на GitHub. Распакуйте ZIP, затем скопируйте весь каталог `vpn-routing-openwrt-0.3.17-1-apk-aarch64_generic` в `/tmp/` на роутере. Для SCP замените `IP_РОУТЕРА` его LAN-адресом. Ключ `-O` включает протокол SCP, который поддерживает Dropbear.

```sh
scp -O -r vpn-routing-openwrt-0.3.17-1-apk-aarch64_generic root@IP_РОУТЕРА:/tmp/
```

На роутере выполните от `root`. Команда с `--allow-untrusted` относится только к этим двум локальным файлам, проверенным по SHA-256. Репозитории и сеть в этой операции отключены.

```sh
cd /tmp/vpn-routing-openwrt-0.3.17-1-apk-aarch64_generic &&
test "$(apk --print-arch)" = aarch64_generic &&
sha256sum -c SHA256SUMS &&
sh check-inactive.sh &&
apk --no-network --repositories-file /dev/null --allow-untrusted add \
    ./vpn-routing-runtime-26.11.9-r1.apk ./luci-app-vpn-routing-0.3.17-r1.apk
```

## 4. Проверьте первое подключение

```sh
apk list --installed luci-app-vpn-routing vpn-routing-runtime
/usr/libexec/vpn-routing/deps/xray version
```

В LuCI откройте **Сеть → VPN-маршрутизация**. Перед подключением проверьте, что выключен flow offload и отсутствует IPv6-маршрут по умолчанию: приложение перехватывает IPv4. Добавьте подписку, выберите сервер, нажмите **Проверить выбранный**, затем **Подключить**. Откройте сайт с устройства в выбранной LAN и проверьте внешний IP.

Чтобы удалить приложение, сначала отключите его в LuCI. Из каталога с комплектом выполните

```sh
sh check-inactive.sh &&
apk --no-network --repositories-file /dev/null del luci-app-vpn-routing vpn-routing-runtime
```
