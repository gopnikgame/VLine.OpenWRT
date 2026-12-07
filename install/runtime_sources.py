"""Fetch and verify the pinned inputs used to build the OpenWrt runtime."""
import hashlib
import io
from urllib.parse import urlsplit
from urllib.request import urlopen
import zipfile


XRAY_VERSION = "26.11.9"
RUNTIME_VERSION = f"{XRAY_VERSION}-1"
XRAY_RELEASE = f"https://github.com/XTLS/Xray-core/releases/download/v{XRAY_VERSION}/"
MANAGER_COMMIT = "10b4cb8afdd6db9ee8ce30f0532831e2c0e2a511"
MANAGER_SOURCE = f"https://raw.githubusercontent.com/rico-x/tproxy-manager/{MANAGER_COMMIT}/"
MANAGER_BIN = "pkg/tproxy-manager/usr/bin/"
TARGETS = {
    "x86_64": (
        "Xray-linux-64.zip",
        "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82",
        "e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d",
        62,
    ),
    "aarch64_cortex-a53": (
        "Xray-linux-arm64-v8a.zip",
        "64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be",
        "c2d1e66a130556d32089adcf38202fcb6f9027e41fb456cc2cda9a5fabdc093a",
        183,
    ),
}
TPROXY = {
    "tproxy-manager.sh": "344d8369125aead4db3c579673dfbcedb4947f5850f492ed3d05810f9f2f27e8",
    "vless2json.sh": "d9a9557150f2a9c9325358cc74cfb941df750e9562911dd471b530a2bbd51ba4",
    "LICENSE": "050398ca09225ed789e93bcf90230627e9b62a0542aabedb5175ec6214311d59",
}
# Existing manual routing profiles store the hashes of these bundled DAT files.
GEO_ARCHIVE = "Xray-geodata-v26.10.31.zip"
GEO_SOURCE = "https://github.com/XTLS/Xray-core/releases/download/v26.10.31/Xray-linux-arm64-v8a.zip"
GEO_ARCHIVE_SHA = "1811c8f1da0c3b6dc707ebaf1c8390e987ba39859a8f0a7aadd8526157f2ec8d"
GEO = {
    "geoip.dat": "ce90dc02a81528109c99d769e1f8fe3071ded6b02a574f31e62d8f4eee312563",
    "geosite.dat": "9ee94acb06e2f795831fb1589c0dc7af9242b0fb8d9196afd981b915b1097ed3",
}
XRAY_LICENSE = "1f256ecad192880510e84ad60474eab7589218784b9a50bc7ceee34c2b91f1d5"
XRAY_README = "067de2af6dc3cfdd17e64ce8e9d47fd0dd4371570f0aa69938a9d51acd0143b3"
MIB = 1024 * 1024
APK_TARGETS = {
    "x86_64": "x86_64",
    "aarch64_generic": "aarch64_cortex-a53",
    "aarch64_cortex-a53": "aarch64_cortex-a53",
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def verified(data, expected, label):
    if digest(data) != expected:
        raise ValueError(f"SHA-256 mismatch: {label}")
    return data


def source(cache, name, url, sha256, limit):
    path = cache / name if cache else None
    if path is not None:
        with path.open("rb") as stream:
            data = stream.read(limit + 1)
    else:
        with urlopen(url, timeout=40) as response:
            final = urlsplit(response.geturl())
            if final.scheme != "https" or final.hostname not in {
                "github.com", "raw.githubusercontent.com", "release-assets.githubusercontent.com",
                "objects.githubusercontent.com",
            }:
                raise ValueError(f"Unexpected upstream origin: {name}")
            data = response.read(limit + 1)
    if not data or len(data) > limit:
        raise ValueError(f"Unexpected upstream size: {name}")
    return verified(data, sha256, name)


def runtime_payload(arch, cache, binary_dir, assets_dir, licenses_dir):
    zip_name, zip_sha, binary_sha, elf_machine = TARGETS[arch]
    downloaded = source(cache, zip_name, XRAY_RELEASE + zip_name, zip_sha, 20 * MIB)
    with zipfile.ZipFile(io.BytesIO(downloaded)) as release:
        for name in ("xray", "LICENSE", "README.md"):
            if release.namelist().count(name) != 1:
                raise ValueError(f"Unexpected Xray archive entry: {name}")
        binary = verified(release.read("xray"), binary_sha, "xray")
        if binary[:6] != b"\x7fELF\x02\x01" or int.from_bytes(binary[18:20], "little") != elf_machine:
            raise ValueError("Xray ELF architecture does not match the selected target")
        files = {
            f"{binary_dir}/xray": binary,
            f"{licenses_dir}/Xray-LICENSE": verified(release.read("LICENSE"), XRAY_LICENSE, "Xray LICENSE"),
            f"{licenses_dir}/Xray-README.md": verified(release.read("README.md"), XRAY_README, "Xray README"),
        }
    geo_archive = source(cache, GEO_ARCHIVE, GEO_SOURCE, GEO_ARCHIVE_SHA, 20 * MIB)
    with zipfile.ZipFile(io.BytesIO(geo_archive)) as release:
        for name, sha in GEO.items():
            if release.namelist().count(name) != 1:
                raise ValueError(f"Unexpected geodata archive entry: {name}")
            files[f"{assets_dir}/{name}"] = verified(release.read(name), sha, name)
    for name, sha in TPROXY.items():
        is_script = name != "LICENSE"
        path = f"{binary_dir}/{name}" if is_script else f"{licenses_dir}/TPROXY-Manager-LICENSE"
        url = MANAGER_SOURCE + (MANAGER_BIN if is_script else "") + name
        files[path] = source(cache, name, url, sha, 128 * 1024)

    executables = tuple(name for name in files if name.startswith(f"{binary_dir}/"))
    return files, executables
