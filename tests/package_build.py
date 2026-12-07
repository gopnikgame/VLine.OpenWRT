"""Exercise the package builders without a network connection or an SDK."""
import gzip
import hashlib
import io
from pathlib import Path
import runpy
import tarfile
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent.parent


def tar_files(data):
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        return {
            entry.name.removeprefix("./"): archive.extractfile(entry).read()
            for entry in archive if entry.isfile()
        }


class PackageContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ipk = runpy.run_path(str(ROOT / "install/package_ipk.py"))
        cls.bundle = runpy.run_path(str(ROOT / "install/build-bundle.py"))
        cls.apk = runpy.run_path(str(ROOT / "install/build-apk.py"))
        cls.app_builder = runpy.run_path(str(ROOT / "luci/build-ipk.py"))
        cls.app = cls.app_builder["build"]()

    def repack(self, outer, part, contents):
        outer[part] = gzip.compress(self.ipk["archive"](contents), mtime=0)
        return gzip.compress(self.ipk["archive"](outer), mtime=0)

    def test_application_matches_reviewed_hooks_and_files(self):
        version, size, payload, hooks = self.bundle["app_metadata"](self.app)
        self.assertEqual(version, self.app_builder["VERSION"])
        self.assertEqual(size, len(gzip.decompress(payload)))
        self.assertEqual(set(tar_files(payload)), set(self.app_builder["FILES"]))
        for name, contents in hooks.items():
            self.assertEqual(contents, (ROOT / "luci/control" / name).read_bytes().replace(b"\r\n", b"\n"))

    def test_reuse_bundle_keeps_the_input_and_manifest(self):
        with tempfile.TemporaryDirectory() as scratch:
            work = Path(scratch)
            app = work / "input.ipk"
            app.write_bytes(self.app)
            for arch in self.bundle["TARGETS"]:
                with self.subTest(arch=arch):
                    out = work / arch
                    checksum = self.bundle["build"](app, out, arch, None, True)
                    self.assertEqual({p.name for p in out.iterdir()}, {"app.ipk", "install.sh", "manifest"})
                    self.assertEqual((out / "app.ipk").read_bytes(), self.app)
                    installer = (out / "install.sh").read_bytes()
                    helper = (ROOT / "install/check-saved-state.sh").read_bytes().replace(b"\r\n", b"\n").strip()
                    self.assertIn(helper, installer)
                    self.assertNotIn(b'$(dirname "$0")/check-saved-state.sh', installer)
                    manifest = (out / "manifest").read_bytes()
                    self.assertEqual(checksum, hashlib.sha256(manifest).hexdigest())
                    fields = dict(line.split(" ", 1) for line in manifest.decode("ascii").splitlines())
                    self.assertEqual(fields["arch"], arch)
                    self.assertEqual(fields["mode"], "reuse")
                    self.assertEqual(fields["app_sha"], hashlib.sha256(self.app).hexdigest())
                    self.assertEqual(fields["runtime_sha"], "-")

    def test_rejects_unreviewed_hooks_and_understated_size(self):
        outer = tar_files(self.app)
        control = tar_files(outer["control.tar.gz"])
        changed_hook = dict(control, postinst=control["postinst"] + b"\n")
        with self.assertRaisesRegex(ValueError, "postinst hook"):
            self.bundle["app_metadata"](self.repack(outer.copy(), "control.tar.gz", changed_hook))
        changed_size = dict(control, control=b"\n".join(
            b"Installed-Size: 1" if line.startswith(b"Installed-Size: ") else line
            for line in control["control"].split(b"\n")
        ))
        with self.assertRaisesRegex(ValueError, "installed size"):
            self.bundle["app_metadata"](self.repack(outer.copy(), "control.tar.gz", changed_size))

    def test_keep_list_and_edition_metadata(self):
        outer = tar_files(self.app)
        payload = tar_files(outer["data.tar.gz"])
        self.assertEqual(payload[self.ipk["KEEP"]], self.ipk["KEEP_CONTENTS"])
        license_path = self.ipk["LICENSE_PATH"]
        if license_path:
            self.assertEqual(payload[license_path], (ROOT / "LICENSE").read_bytes())
            changed_license = dict(payload)
            changed_license[license_path] += b"\n"
            with self.assertRaisesRegex(ValueError, "application license"):
                self.bundle["app_metadata"](self.repack(outer.copy(), "data.tar.gz", changed_license))
        payload[self.ipk["KEEP"]] += b"\n"
        with self.assertRaisesRegex(ValueError, "sysupgrade keep list"):
            self.bundle["app_metadata"](self.repack(outer, "data.tar.gz", payload))

    def test_tar_modes_and_architecture_mapping(self):
        sample = self.ipk["archive"]({"bin/example": b"sample"}, include_dirs=True, executables=("bin/example",))
        with tarfile.open(fileobj=io.BytesIO(sample), mode="r:") as archive:
            self.assertEqual([(e.name, e.mode, e.uid, e.gid, e.mtime) for e in archive], [
                ("./bin", 0o755, 0, 0, 0),
                ("./bin/example", 0o755, 0, 0, 0),
            ])
        for target in self.apk["APK_TARGETS"].values():
            self.assertIn(target, self.bundle["TARGETS"])


if __name__ == "__main__":
    unittest.main()
