#!/usr/bin/env python3
"""Prepare the VPN Routing bundle for OpenWrt 24.10.8 from pinned upstream files."""
import argparse
import gzip
from pathlib import Path
from runpy import run_path
import tarfile
import tempfile
from types import SimpleNamespace
import zipfile


HERE = Path(__file__).resolve().parent
# Release tools can load either checkout by file path in the same Python process.
ipk = SimpleNamespace(**run_path(str(HERE / "package_ipk.py")))
sources = SimpleNamespace(**run_path(str(HERE / "runtime_sources.py")))

# Retain the original programmatic interface used by release scripts.
APP = ipk.APP
APP_DEPENDS = ipk.APP_DEPENDS
RUNTIME = ipk.RUNTIME
RUNTIME_DEPENDS = ipk.RUNTIME_DEPENDS
BIN = ipk.BIN
ASSETS = ipk.ASSETS
LICENSES = ipk.LICENSES
MIB = ipk.MIB
VERSION_RE = ipk.VERSION_RE
member = ipk.member
read_app_ipk = ipk.read_app_ipk
app_metadata = ipk.app_metadata
XRAY_VERSION = sources.XRAY_VERSION
RUNTIME_VERSION = sources.RUNTIME_VERSION
XRAY_RELEASE = sources.XRAY_RELEASE
MANAGER_COMMIT = sources.MANAGER_COMMIT
MANAGER_SOURCE = sources.MANAGER_SOURCE
MANAGER_BIN = sources.MANAGER_BIN
TARGETS = sources.TARGETS
TPROXY = sources.TPROXY
GEO_ARCHIVE = sources.GEO_ARCHIVE
GEO_SOURCE = sources.GEO_SOURCE
GEO_ARCHIVE_SHA = sources.GEO_ARCHIVE_SHA
GEO = sources.GEO
XRAY_LICENSE = sources.XRAY_LICENSE
XRAY_README = sources.XRAY_README
digest = sources.digest
verified = sources.verified
source = sources.source


def runtime_payload(arch, cache):
    return sources.runtime_payload(arch, cache, BIN, ASSETS, LICENSES)


def runtime(arch, cache, archive):
    files, executables = runtime_payload(arch, cache)
    data = archive(files, include_dirs=True, executables=executables)
    control = (
        f"Package: {RUNTIME}\nVersion: {RUNTIME_VERSION}\nArchitecture: {arch}\n"
        f"Depends: {RUNTIME_DEPENDS}\n"
        f"Installed-Size: {len(data)}\nSection: net\nPriority: optional\n"
        f"Maintainer: {ipk.MAINTAINER}\nDescription: {ipk.RUNTIME_DESCRIPTION}\n"
    ).encode("ascii")
    package = archive({
        "debian-binary": b"2.0\n",
        "data.tar.gz": gzip.compress(data, mtime=0),
        "control.tar.gz": gzip.compress(archive({"control": control}), mtime=0),
    })
    return gzip.compress(package, mtime=0), len(data)


def installer_script():
    installer = (HERE / "install.sh").read_bytes().replace(b"\r\n", b"\n")
    helper = (HERE / "check-saved-state.sh").read_bytes().replace(b"\r\n", b"\n").rstrip(b"\n")
    reference = b'cat "$(dirname "$0")/check-saved-state.sh" > "$work/package-operation.sh"'
    if installer.count(reference) != 1 or b"\nSAVED_STATE_FUNCTION\n" in helper + b"\n":
        raise ValueError("Unexpected saved-state helper or installer template")
    embedded = b'cat > "$work/package-operation.sh" <<\'SAVED_STATE_FUNCTION\'\n' + helper + b"\nSAVED_STATE_FUNCTION"
    return installer.replace(reference, embedded)


def build(app, destination, arch, cache, reuse):
    app_data = read_app_ipk(app)
    app_version, app_size, _, _ = app_metadata(app_data)
    if destination.exists() or destination.is_symlink():
        raise ValueError("Choose an output directory that does not exist")
    if not destination.parent.is_dir():
        raise ValueError("Create the parent output directory first")
    runtime_data, runtime_size = (b"", 0) if reuse else runtime(arch, cache, ipk.archive)
    values = {
        "schema": 1,
        "arch": arch,
        "app_version": app_version,
        "app_sha": digest(app_data),
        "app_kib": (app_size + 1023) // 1024,
        "mode": "reuse" if reuse else "bundled",
        "runtime_sha": "-" if reuse else digest(runtime_data),
        "runtime_kib": (runtime_size + 1023) // 1024,
        "xray_sha": TARGETS[arch][2],
        "manager_sha": TPROXY["tproxy-manager.sh"],
        "converter_sha": TPROXY["vless2json.sh"],
        "geoip_sha": GEO["geoip.dat"],
        "geosite_sha": GEO["geosite.dat"],
    }
    manifest = "".join(f"{key} {value}\n" for key, value in values.items()).encode("ascii")

    with tempfile.TemporaryDirectory(prefix=".vpn-routing-bundle-", dir=destination.parent) as scratch:
        staged = Path(scratch) / "bundle"
        staged.mkdir(mode=0o700)
        (staged / "manifest").write_bytes(manifest)
        (staged / "app.ipk").write_bytes(app_data)
        if not reuse:
            (staged / "runtime.ipk").write_bytes(runtime_data)
        (staged / "install.sh").write_bytes(installer_script())
        staged.rename(destination)
    return digest(manifest)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app_ipk", type=Path)
    parser.add_argument("output_dir", type=Path)
    parser.add_argument("--arch", required=True, choices=TARGETS)
    parser.add_argument("--source-dir", type=Path, help="use the pinned upstream files in this local directory")
    parser.add_argument("--reuse-runtime", action="store_true", help="require the exact existing legacy binaries")
    args = parser.parse_args()
    try:
        sha = build(args.app_ipk, args.output_dir, args.arch, args.source_dir, args.reuse_runtime)
    except (OSError, ValueError, KeyError, tarfile.TarError, zipfile.BadZipFile) as exc:
        parser.exit(1, f"{exc}\n")
    print(f"Bundle: {args.output_dir}")
    print(f"Manifest SHA-256: {sha}")


if __name__ == "__main__":
    main()
