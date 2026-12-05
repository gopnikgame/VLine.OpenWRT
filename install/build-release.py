#!/usr/bin/env python3
"""Build the public release archives and their shared installer."""
import argparse
import gzip
from pathlib import Path
import runpy
import tarfile
import tempfile


HERE = Path(__file__).resolve().parent
INSTALLER = "vpn-routing-setup.sh"
RUNTIME_PATHS = {
    "xray_sha": "usr/libexec/vpn-routing/deps/xray",
    "manager_sha": "usr/libexec/vpn-routing/deps/tproxy-manager.sh",
    "converter_sha": "usr/libexec/vpn-routing/deps/vless2json.sh",
    "geoip_sha": "usr/share/vpn-routing/xray/geoip.dat",
    "geosite_sha": "usr/share/vpn-routing/xray/geosite.dat",
}


def pack_bundle(source, archive_path):
    with archive_path.open("xb") as output:
        with gzip.GzipFile(filename="", mode="wb", fileobj=output, mtime=0) as compressed:
            with tarfile.open(mode="w|", fileobj=compressed, format=tarfile.USTAR_FORMAT) as archive:
                for path in sorted(source.iterdir()):
                    if path.is_symlink() or not path.is_file():
                        raise ValueError(f"Unexpected bundle member: {path.name}")
                    entry = tarfile.TarInfo(path.name)
                    entry.size = path.stat().st_size
                    entry.mode = 0o755 if path.suffix == ".sh" else 0o644
                    with path.open("rb") as contents:
                        archive.addfile(entry, contents)


def build(destination, host_apk, cache, sign_key):
    destination = destination.absolute()
    if destination.exists() or destination.is_symlink():
        raise ValueError("Choose a release output directory that does not exist")
    if not destination.parent.is_dir():
        raise ValueError("Create the parent output directory first")

    app_builder = runpy.run_path(str(HERE.parent / "luci" / "build-ipk.py"))
    ipk_builder = runpy.run_path(str(HERE / "build-bundle.py"))
    apk_builder = runpy.run_path(str(HERE / "build-apk.py"))
    version = app_builder["VERSION"]
    runtime_version = ipk_builder["RUNTIME_VERSION"]
    digest = ipk_builder["digest"]
    manifests = {}
    entries = []

    with tempfile.TemporaryDirectory(prefix=".vpn-routing-release-", dir=destination.parent) as scratch:
        work = Path(scratch)
        output = work / "release"
        output.mkdir()
        app = work / "app.ipk"
        app.write_bytes(app_builder["build"]())

        def release_archive(format_name, arch, binary_arch, bundle):
            archive = output / f"vpn-routing-openwrt-{version}-{format_name}-{arch}.tar.gz"
            pack_bundle(bundle, archive)
            entries.append("|".join((
                format_name, arch, digest(archive.read_bytes()), manifests[binary_arch]["runtime_kib"],
            )))

        for arch in ipk_builder["TARGETS"]:
            bundle = work / f"ipk-{arch}"
            ipk_builder["build"](app, bundle, arch, cache, False)
            manifests[arch] = dict(
                line.split(" ", 1) for line in (bundle / "manifest").read_text().splitlines()
            )
            release_archive("ipk", arch, arch, bundle)

        for arch, binary_arch in apk_builder["APK_TARGETS"].items():
            bundle = work / f"apk-{arch}"
            apk_builder["build"](app, bundle, host_apk, cache, sign_key, arch)
            sums = "".join(f"{manifests[binary_arch][key]}  {path}\n" for key, path in RUNTIME_PATHS.items())
            (bundle / "runtime.sha256").write_bytes(sums.encode("ascii"))
            release_archive("apk", arch, binary_arch, bundle)

        setup = (HERE / "setup.sh").read_text(encoding="utf-8")
        for marker, value in (
            ("@SETUP_VERSION@", version),
            ("@SETUP_RUNTIME_VERSION@", runtime_version),
            ("@SETUP_BUNDLES@", "\n".join(entries)),
        ):
            if setup.count(marker) != 1:
                raise ValueError(f"Expected one installer placeholder: {marker}")
            setup = setup.replace(marker, value)
        installer = output / INSTALLER
        installer.write_bytes(setup.encode("utf-8"))
        installer.chmod(0o755)

        checksums = "".join(
            f"{digest(path.read_bytes())}  {path.name}\n" for path in sorted(output.iterdir())
        )
        (output / "SHA256SUMS").write_bytes(checksums.encode("ascii"))
        if destination.exists() or destination.is_symlink():
            raise ValueError("The release output directory was created during the build")
        output.rename(destination)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output_dir", type=Path, help="new directory for public release assets")
    parser.add_argument("--apk", type=Path, required=True, help="OpenWrt 25.12 image builder or SDK host apk")
    parser.add_argument("--source-dir", type=Path, help="local directory with the pinned upstream files")
    parser.add_argument("--sign-key", type=Path, help="optional APK signing key outside the repository")
    args = parser.parse_args()
    build(args.output_dir, args.apk, args.source_dir, args.sign_key)
    print(f"Release assets and SHA256SUMS: {args.output_dir}")


if __name__ == "__main__":
    main()
