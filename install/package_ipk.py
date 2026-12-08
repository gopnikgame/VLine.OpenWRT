"""OpenWrt package metadata, deterministic tar archives and application IPK validation."""
import gzip
import io
from pathlib import Path, PurePosixPath
import re
import tarfile
import zlib


ROOT = Path(__file__).resolve().parent.parent
ROUTING_ID = "vpn-routing"
PRODUCT_NAME = "VPN Routing"
MAINTAINER = "VPN Routing package"
APP = f"luci-app-{ROUTING_ID}"
APP_DESCRIPTION = f"{PRODUCT_NAME} connection control and routing for LuCI."
APP_DEPENDS = (
    "lua, luci-base, luci-lua-runtime, luci-lib-nixio, curl (>= 8.4.0), ca-bundle, "
    "coreutils-timeout, dnsproxy (>= 0.75.0)"
)
CONFLICTS = ("luci-app-vline-routing", "vline-routing-runtime")
LICENSE_PATH = f"usr/share/licenses/{APP}/LICENSE"
KEEP = f"lib/upgrade/keep.d/{ROUTING_ID}"
RUNTIME = f"{ROUTING_ID}-runtime"
RUNTIME_DESCRIPTION = f"Passive Xray and TPROXY runtime for {PRODUCT_NAME}."
RUNTIME_DEPENDS = "ip-full, nftables-json, kmod-nft-tproxy, kmod-nft-fib"
BIN = f"usr/libexec/{ROUTING_ID}/deps"
ASSETS = f"usr/share/{ROUTING_ID}/xray"
LICENSES = f"usr/share/licenses/{RUNTIME}"
MIB = 1024 * 1024
VERSION_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+-[0-9]+\Z")

APP_FILES = {
    *(f"etc/init.d/{ROUTING_ID}-{service}" for service in ("xray", "guard", "restore", "subscription", "failover")),
    KEEP,
    f"usr/lib/lua/luci/{ROUTING_ID.replace('-', '_')}.lua",
    f"usr/share/luci/menu.d/{APP}.json",
}
if LICENSE_PATH:
    APP_FILES.add(LICENSE_PATH)
APP_DIRECTORIES = (
    f"usr/lib/{ROUTING_ID}/",
    f"usr/libexec/{ROUTING_ID}/shim/",
    f"www/luci-static/resources/view/{ROUTING_ID}/",
    f"www/luci-static/resources/{ROUTING_ID}/",
)
LEGACY_KEEP_CONTENTS = (
    f"/etc/{ROUTING_ID}-hwid\n"
    f"/etc/{ROUTING_ID}/policy.json\n"
    f"/etc/{ROUTING_ID}/routing-update.json\n"
    f"/etc/{ROUTING_ID}/geodata/\n"
).encode("ascii")
KEEP_CONTENTS = LEGACY_KEEP_CONTENTS + (
    f"/etc/{ROUTING_ID}/connection.json\n"
    f"/etc/{ROUTING_ID}/providers.json\n"
    f"/etc/{ROUTING_ID}/provider-profiles/\n"
).encode("ascii")


def archive(files, include_dirs=False, executables=()):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.GNU_FORMAT) as tar:
        if include_dirs:
            parents = {str(parent) for name in files for parent in PurePosixPath(name).parents if str(parent) != "."}
            for name in sorted(parents):
                info = tarfile.TarInfo("./" + name)
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                tar.addfile(info)
        for name, contents in sorted(files.items()):
            info = tarfile.TarInfo("./" + name)
            info.size = len(contents)
            info.mode = 0o755 if name in executables else 0o644
            tar.addfile(info, io.BytesIO(contents))
    return buffer.getvalue()


def member(archive, name, limit):
    matches = [entry for entry in archive.getmembers() if entry.name.removeprefix("./") == name]
    if len(matches) != 1 or not matches[0].isfile() or not 0 < matches[0].size <= limit:
        raise ValueError(f"Unexpected IPK archive member: {name}")
    with archive.extractfile(matches[0]) as contents:
        return contents.read()


def read_app_ipk(app):
    with app.open("rb") as stream:
        data = stream.read(2 * MIB + 1)
    if not 0 < len(data) <= 2 * MIB:
        raise ValueError("Unexpected app IPK size")
    return data


def _gzip_tar(compressed, limit, label):
    # Bound the expanded tar, including its headers, before tarfile indexes it.
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as stream:
            data = stream.read(limit + 1)
    except (EOFError, OSError, zlib.error) as exc:
        raise ValueError(f"Invalid {label} gzip stream") from exc
    if len(data) > limit:
        raise ValueError(f"Unexpected {label} size")
    return tarfile.open(fileobj=io.BytesIO(data), mode="r:")


def data_path(entry):
    name = entry.name.removeprefix("./")
    path = PurePosixPath(name)
    if (not path.parts or str(path) != name or path.is_absolute() or ".." in path.parts
            or "\\" in name or ":" in path.parts[0] or any(ord(char) < 32 or char == "\x7f" for char in name)
            or entry.mode & 0o7000 or entry.type not in (tarfile.DIRTYPE, tarfile.REGTYPE, tarfile.AREGTYPE)):
        raise ValueError("Unexpected path, file type or permissions in package data")
    return path


def _app_control(compressed):
    with _gzip_tar(compressed, 64 * 1024, "app control") as control:
        names = [entry.name.removeprefix("./") for entry in control.getmembers()]
        if sorted(names) != ["control", "postinst", "prerm"]:
            raise ValueError("Unexpected app control file or maintainer hook")
        hooks = {}
        for hook in ("postinst", "prerm"):
            expected = (ROOT / "luci" / "control" / hook).read_bytes().replace(b"\r\n", b"\n")
            if member(control, hook, 8192) != expected:
                raise ValueError(f"Unexpected app {hook} hook")
            hooks[hook] = expected
        pairs = [line.split(": ", 1) for line in member(control, "control", 8192).decode("ascii").splitlines()]
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Duplicate app control field")
    version = fields.get("Version", "")
    if fields.get("Package") != APP or fields.get("Architecture") != "all" or not VERSION_RE.fullmatch(version):
        raise ValueError(f"Expected the {PRODUCT_NAME} LuCI application IPK")
    expected = {"Depends": APP_DEPENDS}
    if CONFLICTS:
        expected["Conflicts"] = ", ".join(CONFLICTS)
    allowed = {"Package", "Version", "Architecture", "Section", "Priority", "Installed-Size", "Maintainer", "Description"}
    if set(fields) - allowed - expected.keys() or any(fields.get(key) != value for key, value in expected.items()):
        raise ValueError("Unexpected app dependencies or control fields")
    installed = int(fields.get("Installed-Size", ""))
    if not 0 < installed <= 4 * MIB:
        raise ValueError("Unexpected app installed size")
    return version, installed, hooks


def _validate_app_data(compressed, installed, version):
    version_parts = tuple(map(int, re.split(r"[.-]", version)))
    keep_contents = KEEP_CONTENTS if version_parts >= (0, 5, 0, 1) else LEGACY_KEEP_CONTENTS
    with _gzip_tar(compressed, 8 * MIB, "app data archive") as payload:
        if LICENSE_PATH and member(payload, LICENSE_PATH, 32 * 1024) != (ROOT / "LICENSE").read_bytes():
            raise ValueError("Unexpected application license")
        files, directories, parents = set(), set(), set()
        total_size = 0
        for entry in payload:
            path = data_path(entry)
            if path in directories or path in files:
                raise ValueError("Duplicate path in app data")
            if entry.isdir():
                directories.add(path)
                continue
            name = str(path)
            if name not in APP_FILES and not name.startswith(APP_DIRECTORIES):
                raise ValueError("Unexpected app data file")
            total_size += entry.size
            if total_size > installed:
                raise ValueError("Package payload exceeds its declared installed size")
            files.add(path)
            parents.update(path.parents)
            if name == KEEP:
                with payload.extractfile(entry) as keep:
                    if keep.read(len(keep_contents) + 1) != keep_contents:
                        raise ValueError(f"Unexpected {PRODUCT_NAME} sysupgrade keep list")
        if directories - parents or files & parents:
            raise ValueError("Unexpected directory in app data")


def app_metadata(data):
    """Verify a local LuCI IPK before including it in an IPK bundle or APK."""
    if not 0 < len(data) <= 2 * MIB:
        raise ValueError("Unexpected app IPK size")
    with _gzip_tar(data, 3 * MIB, "app IPK archive") as app:
        names = [entry.name.removeprefix("./") for entry in app.getmembers()]
        if sorted(names) != ["control.tar.gz", "data.tar.gz", "debian-binary"]:
            raise ValueError("Unexpected app archive layout")
        if member(app, "debian-binary", 4) != b"2.0\n":
            raise ValueError("Unexpected app IPK format")
        control = member(app, "control.tar.gz", 64 * 1024)
        payload = member(app, "data.tar.gz", 2 * MIB)
    version, installed, hooks = _app_control(control)
    _validate_app_data(payload, installed, version)
    return version, installed, payload, hooks
