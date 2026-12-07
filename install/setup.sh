#!/bin/sh
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH LC_ALL=C
unset APK_CONFIG OFFLINE_ROOT IPKG_INSTROOT
umask 077

version='@SETUP_VERSION@'
runtime='@SETUP_RUNTIME_VERSION@'
bundles='@SETUP_BUNDLES@'

stage=preflight
work=
backup=
lock=
finish() {
    rc=$?
    case "$work" in /tmp/vpn-routing-setup.????????) rm -rf -- "$work" || : ;; esac
    if [ -n "$lock" ]; then rmdir "$lock" || :; fi
    if [ "$rc" -ne 0 ]; then
        printf 'VPN Routing. Ошибка на этапе %s, код %s.\n' "$stage" "$rc" >&2
        if [ -n "$backup" ]; then printf 'Резервная копия: %s\n' "$backup" >&2; fi
    fi
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
fail() { printf '%s\n' "$1" >&2; exit 1; }

sha() { sha256sum "$1" | awk '{ print $1 }'; }
valid_sha() {
    test "${#1}" -eq 64 || return 1
    case "$1" in *[!0-9a-f]*) return 1 ;; esac
}

apk_read() { apk --no-network --repositories-file /dev/null "$@"; }
apk_local() { apk_read --allow-untrusted "$@"; }

installed() {
    awk -v prefix="$1-" 'index($1,prefix)==1 { print substr($1,length(prefix)+1); exit }' "$work/installed"
}

running_module() {
    modules="/lib/modules/$kernel_release"
    for extension in ko ko.gz ko.xz ko.zst; do
        if [ -r "$modules/$1.$extension" ]; then return 0; fi
    done
    [ -d "/sys/module/$1" ] && [ ! -e "/sys/module/$1/initstate" ] ||
        { [ -r "$modules/modules.builtin" ] && grep -Eq "/$1[.]ko$" "$modules/modules.builtin"; }
}

runtime_intact() {
    test -x "$bins/xray" && test -x "$bins/tproxy-manager.sh" && test -x "$bins/vless2json.sh" &&
        (cd / && sha256sum -c "$bundle_dir/runtime.sha256" >/dev/null 2>&1)
}

check_apk_plan() {
    # Drop the progress prefix before reading actions such as "Updating pinning".
    awk -v mode="$2" -v modules="$3" '
        /^OK: / { summary=1 }
        /^[ \t]*\([ \t]*[0-9]+\/[0-9]+\)[ \t]/ {
            changes++
            line=$0
            sub(/^[ \t]*\([^)]*\)[ \t]+/, "", line)
            split(line, fields, /[ \t]+/)
            action=fields[1]
            name=fields[2]
            sub(/@.*/, "", name)
            app=(name=="luci-app-vpn-routing" || name=="vpn-routing-runtime")
            if (action !~ /^(Installing|Reinstalling|Replacing|Upgrading)$/ ||
                name !~ /^[A-Za-z0-9_.+-]+$/ || name ~ /^kernel($|-)/ ||
                (name ~ /^kmod-/ && (modules!=1 || action!="Installing")) ||
                (mode=="local" && !app) || (mode=="deps" && app)) bad=1
        }
        END { exit(bad || !changes || !summary) }
    ' "$1" || fail 'Не удалось подтвердить безопасный план установки APK.'
}

backup_apk() {
    stage=backup
    backup=$(mktemp -d /tmp/vpn-routing-backup.XXXXXXXX)
    sysupgrade -b "$backup/config.tar.gz" >"$work/backup.log" 2>&1 &&
        test -s "$backup/config.tar.gz" && tar -tzf "$backup/config.tar.gz" >/dev/null ||
        fail 'Не удалось создать резервную копию настроек OpenWrt.'
    cp "$work/installed" "$backup/packages.txt"
    set --
    for item in etc/vpn-routing etc/vpn-routing-hwid; do
        if [ -e "/$item" ] || [ -L "/$item" ]; then set -- "$@" "$item"; fi
    done
    if [ "$#" -gt 0 ]; then
        tar -czf "$backup/vpn-routing-settings.tar.gz" -C / "$@" &&
            tar -tzf "$backup/vpn-routing-settings.tar.gz" >/dev/null ||
            fail 'Не удалось сохранить настройки VPN Routing и HWID.'
    fi
    (cd "$backup" && sha256sum ./*.tar.gz ./packages.txt >SHA256SUMS && sha256sum -c SHA256SUMS >/dev/null)
    printf 'Резервная копия: %s\n' "$backup"
}

install_dependencies() {
    set --
    for dependency in lua luci-base luci-lua-runtime luci-lib-nixio 'curl>=8.4.0' ca-bundle \
        coreutils-timeout 'dnsproxy>=0.75.0' ip-full nftables-json; do
        if ! apk_read info -e "$dependency" >/dev/null 2>&1; then set -- "$@" "$dependency"; fi
    done
    allow_modules=0
    if ! apk_read info -e kmod-nft-tproxy kmod-nft-fib >/dev/null 2>&1; then
        case "$(installed kernel)" in
            "$kernel_release"|"${kernel_release}"~*|"${kernel_release}"-r*) allow_modules=1 ;;
            *) fail "Для ядра $kernel_release нужны модули TPROXY и FIB из комплекта этой прошивки." ;;
        esac
        for dependency in kmod-nft-tproxy kmod-nft-fib; do
            if ! apk_read info -e "$dependency" >/dev/null 2>&1; then set -- "$@" "$dependency"; fi
        done
    fi
    [ "$#" -gt 0 ] || fail 'APK отклонил локальные пакеты при наличии всех зависимостей.'
    stage=apk-dependencies
    apk update >"$work/apk-index.log" 2>&1 ||
        fail 'Не удалось обновить индекс APK. Проверьте доступ к репозиториям прошивки.'
    apk -v --simulate add "$@" >"$work/deps.plan" 2>&1 ||
        fail 'Не удалось разрешить зависимости через репозитории этой прошивки.'
    check_apk_plan "$work/deps.plan" deps "$allow_modules"
    apk add "$@" >"$work/deps.log" 2>&1 ||
        fail 'APK сообщил ошибку при установке зависимостей.'
}

verify_free_space() {
    free_kib=$(df -Pk / | awk 'NR==2 { print $4 }')
    case "$free_kib" in ''|*[!0-9]*) fail 'Не удалось определить свободное место на роутере.' ;; esac
    [ "$free_kib" -ge "$needed_kib" ] ||
        fail "Для выбранных пакетов нужно $needed_kib КиБ. Свободно $free_kib КиБ."
}

check_nft() {
    table=vpn_setup_probe_$$
    nft -c -f - >"$work/nft.check" 2>&1 <<EOF ||
add table inet $table
add chain inet $table pre { type filter hook prerouting priority -150; policy accept; }
add rule inet $table pre fib daddr type local return
add rule inet $table pre meta nfproto ipv4 meta l4proto tcp tproxy ip to 127.0.0.1:61229 accept
add rule inet $table pre meta nfproto ipv4 meta l4proto udp tproxy ip to 127.0.0.1:61229 accept
EOF
        fail 'nft не подтвердил поддержку TPROXY и FIB для загруженного ядра.'
}

apply_apk() {
    set -- -c 'check=$1; shift; sh "$check" && exec apk --no-network --repositories-file /dev/null --allow-untrusted add "$@"' \
        vpn-routing-setup "$bundle_dir/check-inactive.sh" "$@"
    if [ -z "$app_old" ]; then
        /bin/sh "$@"
        return
    fi

    # Keep the existing application's operation lock while APK replaces its files.
    lua - "$@" <<'LUA'
local nixio = require("nixio")
local platform = dofile("/usr/lib/vpn-routing/platform.lua")
local ok = platform.with_lock(function()
    local pid = nixio.fork()
    if not pid then return false end
    if pid == 0 then
        nixio.exec("/bin/sh", unpack(arg))
        os.exit(126)
    end
    local _, state, code = nixio.waitpid(pid)
    return state == "exited" and code == 0
end)
os.exit(ok and 0 or 1)
LUA
}

install_apk() {
    stage=apk-preflight
    export APK_CONFIG=/dev/null
    test -x /www/cgi-bin/luci && test -x /etc/init.d/uhttpd ||
        fail 'Требуется прошивка с LuCI и uhttpd.'
    test -x /sbin/sysupgrade || fail 'На роутере недоступно резервное копирование через sysupgrade.'
    app_name=luci-app-vpn-routing
    runtime_name=vpn-routing-runtime
    app_version="${version%-*}-r${version##*-}"
    runtime_version="${runtime%-*}-r${runtime##*-}"
    bins=/usr/libexec/vpn-routing/deps
    kernel_release=$(uname -r)
    apk_read list --installed >"$work/installed" 2>"$work/apk-query.log" ||
        fail 'Не удалось прочитать список установленных APK.'
    app_old=$(installed "$app_name")
    runtime_old=$(installed "$runtime_name")
    if [ -n "$(installed luci-app-vline-routing)$(installed vline-routing-runtime)" ]; then
        fail 'На роутере установлена другая редакция VLine. Сначала отключите её и удалите её пакеты.'
    fi
    for pair in "$app_old:$app_version" "$runtime_old:$runtime_version"; do
        old=${pair%:*}
        if [ -n "$old" ]; then
            comparison=$(apk version -t "$old" "${pair#*:}")
            case "$comparison" in
                '<'|'=') ;;
                '>') fail 'На роутере установлена более новая версия. Возьмите свежий скрипт установки.' ;;
                *) fail 'Не удалось сравнить версии установленных пакетов.' ;;
            esac
        fi
    done
    bundle_dir="$work/bundle"
    (cd "$bundle_dir" && sha256sum -c SHA256SUMS >/dev/null) ||
        fail 'Контрольная сумма файла из APK-комплекта не совпала.'

    set --
    needed_kib=1024
    if [ "$app_old" != "$app_version" ] || [ ! -s /usr/share/luci/menu.d/luci-app-vpn-routing.json ]; then
        set -- "$bundle_dir/$app_name-$app_version.apk"
    fi
    if [ "$runtime_old" != "$runtime_version" ] || ! runtime_intact; then
        set -- "$@" "$bundle_dir/$runtime_name-$runtime_version.apk"
        needed_kib=$((needed_kib + runtime_kib))
    fi
    if [ "$#" -gt 0 ]; then
        if command -v nft >/dev/null 2>&1; then
            sh "$bundle_dir/check-inactive.sh" ||
                fail 'Отключите VPN Routing в LuCI и повторите установку.'
        elif [ -n "$app_old$runtime_old" ] || [ -e /etc/vpn-routing/connection.json ] ||
            [ -e /var/run/vpn-routing/operation.json ]; then
            fail 'Не удалось проверить состояние перехвата. Требуется работающая команда nft.'
        fi
        verify_free_space
        if apk_read info -e kmod-nft-tproxy kmod-nft-fib >/dev/null 2>&1; then
            running_module nft_tproxy && running_module nft_fib_inet ||
                fail "Пакеты модулей числятся установленными, но модулей для ядра $kernel_release нет."
        fi
        backup_apk
        stage=apk-plan
        if ! apk_local -v --simulate add "$@" >"$work/apk.plan" 2>&1; then
            install_dependencies
            stage=apk-plan
            apk_local -v --simulate add "$@" >"$work/apk.plan" 2>&1 ||
                fail 'APK не может установить локальные пакеты с текущими зависимостями.'
        fi
        check_apk_plan "$work/apk.plan" local 0
        running_module nft_tproxy && running_module nft_fib_inet ||
            fail "Требуются модули TPROXY и FIB для ядра $kernel_release."
        check_nft
        verify_free_space
        stage=apk-install
        apply_apk "$@" >"$work/apk-install.log" 2>&1 ||
            fail 'Установка APK прервана. Убедитесь, что VPN Routing отключён и текущая операция завершилась.'
    fi

    stage=apk-verify
    apk_read info -e "$app_name=$app_version" "$runtime_name=$runtime_version" >/dev/null 2>&1
    runtime_intact || fail 'Проверка файлов Xray и TPROXY после установки не пройдена.'
    "$bins/xray" version >"$work/xray.version"
    test "$(awk 'NR==1 && $1=="Xray" { print $2 }' "$work/xray.version")" = "${runtime%-*}"
    test -s /usr/share/luci/menu.d/luci-app-vpn-routing.json
    test -x /etc/init.d/vpn-routing-xray
    test -z "$(find /etc/rc.d -name 'S??vpn-routing-xray')" || fail 'Сохранился отдельный автозапуск Xray.'
    running_module nft_tproxy && running_module nft_fib_inet ||
        fail "Требуются модули TPROXY и FIB для ядра $kernel_release."
    check_nft
    for name in guard restore subscription failover; do
        service="/etc/init.d/vpn-routing-$name"
        test -x "$service" && "$service" enabled ||
            fail "Служба vpn-routing-$name не включена."
    done
    /etc/init.d/vpn-routing-subscription running && /etc/init.d/vpn-routing-failover running ||
        fail 'Фоновые службы VPN Routing не запущены.'
    if [ "$#" -gt 0 ]; then
        sh "$bundle_dir/check-inactive.sh" ||
            fail 'После установки обнаружен активный Xray или перехват.'
    fi
    printf 'VPN Routing %s установлен. Откройте «Сеть → VPN-маршрутизация» в LuCI.\n' "$version"
}

test "$#" -eq 0 || fail 'Запустите sh vpn-routing-setup.sh без параметров.'
test "$(id -u)" -eq 0 || fail 'Запустите установщик от root.'
for value in "$version" "$runtime"; do
    printf '%s\n' "$value" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+-[0-9]+$' ||
        fail 'Используйте готовый vpn-routing-setup.sh из публичной сборки.'
done
platform=$(ubus call system board)
platform_version=$(printf '%s\n' "$platform" | jsonfilter -e '@.release.version')
case "$platform_version" in
    24.10.*)
        command -v opkg >/dev/null 2>&1 || fail 'На этой прошивке отсутствует opkg.'
        format=ipk
        architectures=$(opkg print-architecture)
        arch=$(printf '%s\n' "$architectures" | awk '
            $1=="arch" && $2!="all" && $2!="noarch" && $3 ~ /^[0-9]+$/ && $3+0>priority {
                arch=$2; priority=$3+0
            }
            END { print arch }
        ')
        ;;
    25.12.*)
        command -v apk >/dev/null 2>&1 || fail 'На этой прошивке отсутствует apk.'
        format=apk
        if [ -e /etc/apk/arch ] || [ -L /etc/apk/arch ]; then
            arch=$(awk 'NF { print $1; exit }' /etc/apk/arch)
        else
            arch=$(apk --print-arch)
        fi
        ;;
    *) fail "Для этой прошивки ($platform_version) поддерживаемого комплекта нет." ;;
esac
case "$(uname -m):$arch" in
    x86_64:x86_64|aarch64:aarch64_generic|aarch64:aarch64_cortex-a53) ;;
    *) fail "Для архитектуры $arch поддерживаемого комплекта нет." ;;
esac
row=$(printf '%s\n' "$bundles" | awk -F '|' -v f="$format" -v a="$arch" '
    NF==4 && $1==f && $2==a { print; found++ }
    END { exit(found!=1) }
') || fail "В выпуске $version нет комплекта $format для $arch."
IFS='|' read -r bundle_format bundle_arch archive_sha runtime_kib <<EOF
$row
EOF
valid_sha "$archive_sha" || fail 'В установщике нет контрольной суммы комплекта.'
case "$runtime_kib" in ''|*[!0-9]*) fail 'В установщике неверно указан размер комплекта.' ;; esac

stage=verify-bundle
mkdir /tmp/vpn-routing-setup.lock 2>/dev/null || fail 'Установка уже запущена.'
lock=/tmp/vpn-routing-setup.lock
work=$(mktemp -d /tmp/vpn-routing-setup.XXXXXXXX)
script_dir=$(CDPATH='' cd -- "$(dirname "$0")" && pwd -P)
asset="vpn-routing-openwrt-$version-$format-$arch.tar.gz"
archive="$work/$asset"
if [ -e "$script_dir/$asset" ] || [ -L "$script_dir/$asset" ]; then
    test -f "$script_dir/$asset" && test ! -L "$script_dir/$asset" ||
        fail 'Рядом с установщиком нет обычного файла комплекта.'
    cp "$script_dir/$asset" "$archive"
else
    stage=download
    url="https://github.com/gopnikgame/VLine.OpenWRT/releases/download/v$version/$asset"
    printf 'Загружаем VPN Routing %s для %s (%s).\n' "$version" "$arch" "$format"
    if command -v curl >/dev/null 2>&1; then
        curl -q -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 10 --max-time 180 \
            --output "$archive" "$url" || fail 'Не удалось скачать комплект с GitHub.'
    elif command -v wget >/dev/null 2>&1; then
        wget -q -T 60 -O "$archive" "$url" || fail 'Не удалось скачать комплект с GitHub.'
    else
        fail 'Поместите комплект рядом со скриптом или установите HTTPS-загрузчик wget либо curl.'
    fi
fi
stage=verify-bundle
test "$(sha "$archive")" = "$archive_sha" || fail 'Контрольная сумма архива не совпала.'
mkdir "$work/bundle"
tar -xzf "$archive" -C "$work/bundle"
rm -f -- "$archive"

if [ "$format" = ipk ]; then
    stage=ipk-install
    sh "$work/bundle/install.sh" --install "$(sha "$work/bundle/manifest")" "$work/bundle"
else
    install_apk
fi
