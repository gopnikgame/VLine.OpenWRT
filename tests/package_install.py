"""Run the IPK transaction against OpenWrt's real Lua, nixio and jsonfilter.

Set OPENWRT_TEST_ROOTFS to an x86_64 SDK root filesystem and run as Linux root.
Only selected binaries and libraries are copied into a disposable chroot.
"""
import os
from pathlib import Path
import runpy
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parent.parent
SYSROOT = os.environ.get("OPENWRT_TEST_ROOTFS")


@unittest.skipUnless(SYSROOT and sys.platform == "linux" and os.geteuid() == 0,
                     "requires OPENWRT_TEST_ROOTFS and Linux chroot")
class InstallTransaction(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scratch = tempfile.TemporaryDirectory(prefix="openwrt-opkg-test-")
        cls.addClassCleanup(cls.scratch.cleanup)
        cls.root = Path(cls.scratch.name)
        cls.routing_id = runpy.run_path(str(ROOT / "install/package_ipk.py"))["ROUTING_ID"]
        original = Path(SYSROOT)
        for dirname in ("lib", "usr/lib"):
            (cls.root / dirname).mkdir(parents=True, exist_ok=True)
            for library in (original / dirname).glob("*.so*"):
                shutil.copy2(library, cls.root / dirname / library.name, follow_symlinks=False)
        for binary in ("bin/busybox", "usr/bin/lua5.1", "usr/bin/ucode", "usr/lib/ucode/fs.so", "usr/lib/lua/nixio.so"):
            target = cls.root / binary
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(original / binary, target)
        shutil.copytree(original / "usr/lib/lua/nixio", cls.root / "usr/lib/lua/nixio")
        (cls.root / "usr/bin/lua").symlink_to("lua5.1")
        for command in ("sh", "awk", "cat", "cmp", "find", "grep", "pidof", "sleep", "wc"):
            (cls.root / "bin" / command).symlink_to("busybox")
        for name in ("var/run", "etc/rc.d", "proc/net", "dev", "test-tools"):
            (cls.root / name).mkdir(parents=True)
        (cls.root / "dev/null").touch()
        for name in ("tcp", "tcp6", "udp", "udp6"):
            (cls.root / "proc/net" / name).touch()
        for name in ("ip", "nft"):
            tool = cls.root / "test-tools" / name
            tool.write_text("#!/bin/sh\nexit 0\n")
            tool.chmod(0o755)
        opkg = cls.root / "bin/opkg"
        opkg.write_text("""#!/bin/sh
[ "$OPKG_CONF_DIR" = /plan/conf.d ] && [ "$1" = -f ] && [ "$2" = /plan/opkg.conf ] || exit 64
shift 2
case "$1" in
    list-installed) cat /plan/packages ;;
    install)
        shift
        printf '%s\\n' "$@" > /plan/args
        echo "$$" > /plan/package-pid
        : > /plan/running
        while [ -e /plan/hold ]; do sleep 1; done
        exit "$(cat /plan/status)"
        ;;
    *) exit 64 ;;
esac
""")
        opkg.chmod(0o755)
        installer = (ROOT / "install/install.sh").read_text(encoding="utf-8")
        start = 'cat >> "$work/package-operation.sh" <<\'PACKAGE_OPERATION\'\n'
        state = (ROOT / "install/check-saved-state.sh").read_text(encoding="utf-8")
        cls.operation = state + installer.split(start, 1)[1].split("\nPACKAGE_OPERATION\n", 1)[0] + "\n"

    def setUp(self):
        self.plan = self.root / "plan"
        self.plan.mkdir()
        self.addCleanup(shutil.rmtree, self.plan)
        self.settings = self.root / "etc" / self.routing_id
        self.settings.mkdir()
        self.addCleanup(shutil.rmtree, self.settings)
        self.lib = self.root / "usr/lib" / self.routing_id
        self.lib.mkdir()
        self.addCleanup(shutil.rmtree, self.lib)
        self.state = self.settings / "connection.json"
        self.platform = self.lib / "platform.lua"
        self.platform.write_bytes((ROOT / "luci/runtime/platform.lua").read_bytes())
        (self.lib / "route_json.lua").write_bytes((ROOT / "route_json.lua").read_bytes())
        (self.plan / "package-operation.sh").write_text(self.operation)
        (self.plan / "before").write_text("base - 1\n")
        (self.plan / "packages").write_text("base - 1\n")
        (self.plan / "status").write_text("0")

    def command(self, command, *args):
        script = 'work=/plan; app_old=$1; shift; . /plan/package-operation.sh; ' + command
        return ["chroot", str(self.root), "/bin/sh", "-ec", script, "test", *args]

    def execute(self, command, *args):
        return subprocess.run(self.command(command, *args), capture_output=True, timeout=10,
                              env={"PATH": "/test-tools:/usr/bin:/bin:" + os.environ["PATH"]})

    def lock_status(self):
        program = (
            'local p=dofile("/usr/lib/' + self.routing_id + '/platform.lua"); '
            'local ok,reason=p.with_lock(function() return true end); '
            'os.exit(ok and 0 or (reason=="operation_pending" and 75 or 74))'
        )
        return subprocess.run(["chroot", str(self.root), "/usr/bin/lua", "-e", program], timeout=5).returncode

    def test_update_holds_connection_lock_and_preserves_opkg_status(self):
        self.state.write_text('{"resume": false}')
        (self.plan / "hold").touch()
        (self.plan / "status").write_text("17")
        args = ["runtime.ipk", "app package.ipk", "dnsproxy"]
        process = subprocess.Popen(self.command('apply_packages "$@"', "0.3.1-1", *args),
                                   env={"PATH": "/test-tools:/usr/bin:/bin:" + os.environ["PATH"]})
        try:
            deadline = time.monotonic() + 10
            while not (self.plan / "running").is_file() and process.poll() is None and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertTrue((self.plan / "running").is_file())
            package_pid = int((self.plan / "package-pid").read_text())
            status = Path(f"/proc/{package_pid}/status").read_text()
            supervisor = int(next(line.split()[1] for line in status.splitlines() if line.startswith("PPid:")))
            for signum in (signal.SIGTERM, signal.SIGHUP):
                os.kill(supervisor, signum)
                time.sleep(0.05)
                self.assertEqual(self.lock_status(), 75)
            self.assertEqual(Path(f"/proc/{supervisor}/exe").resolve().name, "lua5.1")
            self.assertEqual(self.lock_status(), 75)
            contender = self.execute('apply_packages "$@"', "0.3.1-1", "second.ipk")
            self.assertNotEqual(contender.returncode, 0)
            # Installed files still require their lock if the package query returns an empty version.
            self.assertNotEqual(self.execute('apply_packages "$@"', "", "second.ipk").returncode, 0)
        finally:
            (self.plan / "hold").unlink()
            process.wait(timeout=10)
        self.assertEqual(process.returncode, 0)
        self.assertEqual((self.plan / "args").read_text().splitlines(), args)
        self.assertEqual((self.plan / "opkg.rc").read_text().strip(), "17")
        self.assertEqual(self.lock_status(), 0)

    def test_invalid_state_and_changed_plan_stop_before_opkg(self):
        for contents in ('{', '[]', '{"resume": true}', '{"resume":"false"}',
                         '{"resume":null}', '{"resume":false} trailing', '{"resume":true,"resume":false}'):
            with self.subTest(contents=contents):
                self.state.write_text(contents)
                result = self.execute('apply_packages "$@"', "0.3.1-1", "app.ipk")
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((self.plan / "running").exists())
                self.assertNotIn(contents.encode(), result.stdout + result.stderr)
        self.state.write_text('{"legacy": true}')
        (self.plan / "packages").write_text("changed - 1\n")
        self.assertNotEqual(self.execute('apply_packages "$@"', "0.3.1-1", "app.ipk").returncode, 0)
        self.assertFalse((self.plan / "running").exists())
        (self.plan / "packages").write_text("base - 1\n")
        self.assertEqual(self.execute('apply_packages "$@"', "0.3.1-1", "app.ipk").returncode, 0)

    def test_first_install_without_lua_and_incomplete_installed_app(self):
        self.platform.unlink()
        (self.lib / "route_json.lua").unlink()
        lua = self.root / "usr/bin/lua"
        lua.unlink()
        self.addCleanup(lua.symlink_to, "lua5.1")
        self.assertNotEqual(self.execute('apply_packages "$@"', "0.3.1-1", "app.ipk").returncode, 0)
        self.assertFalse((self.plan / "running").exists())
        for contents in (None, '{}', '{"resume":false}', '{"resume":false,"array":[{},1e+3,"a,}"]}'):
            with self.subTest(contents=contents):
                if contents:
                    self.state.write_text(contents)
                self.assertEqual(self.execute('apply_packages "$@"', "", "app.ipk").returncode, 0)
        for contents in ('{', '[]', '{"resume":true}', '{"resume":"false"}', '{"resume":null}', '{} {}',
                         '{"nested":{"a":1,}}', '{"resume":true,"resume":false}', r'{"resume":false,"r\u0065sume":false}'):
            with self.subTest(contents=contents):
                self.state.write_text(contents)
                check = f'saved_state_inactive /etc/{self.routing_id}/connection.json /usr/lib/{self.routing_id}/route_json.lua'
                self.assertNotEqual(self.execute(check, "").returncode, 0)

    def test_packaged_apk_precheck_uses_saved_state(self):
        generated = runpy.run_path(str(ROOT / "install/build-apk.py"))["CHECK_INACTIVE"]
        (self.plan / "check-inactive.sh").write_bytes(generated)
        for contents, expected in (('{}', 0), ('{"resume":true}', 1), ('{', 1)):
            with self.subTest(contents=contents):
                self.state.write_text(contents)
                self.assertEqual(self.execute('sh /plan/check-inactive.sh', "").returncode, expected)


if __name__ == "__main__":
    unittest.main()
