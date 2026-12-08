#!/usr/bin/env python3
"""Build the VPN Routing LuCI package in the OpenWrt 24.10 ipkg-build format."""
import argparse
import gzip
import hashlib
from pathlib import Path
import runpy


HERE = Path(__file__).resolve().parent
ipk = runpy.run_path(str(HERE.parent / "install" / "package_ipk.py"))
PACKAGE = ipk["APP"]
VERSION = "0.5.0-1"
KEEP = ipk["KEEP"]
CONFLICTS = ipk["CONFLICTS"]
LICENSE_PATH = ipk["LICENSE_PATH"]
archive = ipk["archive"]
EXECUTABLES = {
    "etc/init.d/vpn-routing-xray": HERE / "root/etc/init.d/vpn-routing-xray",
    "etc/init.d/vpn-routing-guard": HERE / "root/etc/init.d/vpn-routing-guard",
    "etc/init.d/vpn-routing-restore": HERE / "root/etc/init.d/vpn-routing-restore",
    "etc/init.d/vpn-routing-subscription": HERE / "root/etc/init.d/vpn-routing-subscription",
    "etc/init.d/vpn-routing-failover": HERE / "root/etc/init.d/vpn-routing-failover",
    "usr/libexec/vpn-routing/shim/uci": HERE / "runtime/shim/uci",
}
FILES = {
    KEEP: HERE / ("root/" + KEEP),
    LICENSE_PATH: HERE.parent / "LICENSE",
    "usr/lib/lua/luci/vpn_routing.lua": HERE / "root/usr/lib/lua/luci/vpn_routing.lua",
    f"usr/share/luci/menu.d/{PACKAGE}.json": HERE / f"root/usr/share/luci/menu.d/{PACKAGE}.json",
    "www/luci-static/resources/view/vpn-routing/preview.js":
        HERE / "htdocs/luci-static/resources/view/vpn-routing/preview.js",
    **{f"www/luci-static/resources/vpn-routing/{name}": HERE / f"htdocs/luci-static/resources/vpn-routing/{name}"
       for name in ("preview.css", "common.js", "subscription.js", "reserve.js", "failover.js",
                    "connection.js", "provider-rules.js", "routing.js", "dns.js", "settings.js")},
    **{f"usr/lib/vpn-routing/{name}": HERE.parent / name for name in ("route_core.lua", "route_json.lua")},
    **{f"usr/lib/vpn-routing/{name}.lua": HERE / f"runtime/{name}.lua"
       for name in ("platform", "device", "subscription", "probe", "capture", "guard", "service", "connection",
                    "state", "policy", "catalog", "providers", "provider_connection", "routing", "geodata", "dns", "dns_profiles", "backend",
                    "restore", "refresh", "failover", "server_protocols", "tunnel_profiles")},
    **EXECUTABLES,
}


def build():
    contents = {name: path.read_bytes() for name, path in FILES.items()}
    for name in (*EXECUTABLES, KEEP):
        contents[name] = contents[name].replace(b"\r\n", b"\n")
    data = archive(contents, include_dirs=True, executables=EXECUTABLES)
    control = (
        f"Package: {PACKAGE}\nVersion: {VERSION}\nArchitecture: all\n"
        f"Depends: {ipk['APP_DEPENDS']}\n"
        f"Conflicts: {', '.join(CONFLICTS)}\n"
        "Section: luci\nPriority: optional\n"
        f"Installed-Size: {len(data)}\n"
        f"Maintainer: {ipk['MAINTAINER']}\nDescription: {ipk['APP_DESCRIPTION']}\n"
    ).encode("ascii")
    hooks = {name: (HERE / "control" / name).read_bytes().replace(b"\r\n", b"\n")
             for name in ("postinst", "prerm")}
    return gzip.compress(archive({
        "debian-binary": b"2.0\n",
        "data.tar.gz": gzip.compress(data, mtime=0),
        "control.tar.gz": gzip.compress(archive({"control": control, **hooks}, executables=hooks), mtime=0),
    }), mtime=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="existing destination directory")
    args = parser.parse_args()
    path = args.output / f"{PACKAGE}_{VERSION}_all.ipk"
    contents = build()
    with path.open("xb") as output:
        output.write(contents)
    print(f"{hashlib.sha256(contents).hexdigest()}  {path}")


if __name__ == "__main__":
    main()
