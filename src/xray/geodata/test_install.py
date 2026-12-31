"""Linux integration tests. Run as root inside a disposable container."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

INSTALL = Path(__file__).with_name("install.py").read_text()
DOWNLOAD = Path(__file__).with_name("download.py").read_text()
TARGET = "/usr/local/share/xray"


@unittest.skipUnless(sys.platform == "linux" and os.getuid() == 0, "Linux container root required")
class GeoDataTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.root.chmod(0o755)
        self.assets = self.root / TARGET[1:]
        self.assets.mkdir(parents=True)
        self.files = [self.assets / name for name in ("geoip.dat", "geosite.dat")]
        for path in [self.assets, *self.files]:
            if path != self.assets:
                path.write_bytes(b"old")
                path.chmod(0o640)
            os.chown(path, 1234, 1235)
        # Redirect only the installer's initial root lookup into our test tree.
        self.script = INSTALL.replace('os.chdir("/")', 'os.chdir(' + repr(tmp.name) + ')')
        self.assertNotEqual(self.script, INSTALL)

    def run_install(self, code=0, data=b"new1new2", **options):
        result = subprocess.run(
            [sys.executable, "-I", "-c", self.script, TARGET, "4", "4"],
            input=data, **options,
        )
        self.assertEqual(result.returncode, code)
        self.assertFalse(list(self.assets.glob(".feldjaeger-*")))

    def test_owner_and_backup(self):
        self.run_install()
        for i, path in enumerate(self.files, 1):
            self.assertEqual(path.read_bytes(), ("new" + str(i)).encode())
            backup = Path(str(path) + ".feldjaeger.prev")
            self.assertEqual(backup.read_bytes(), b"old")
            for item in (path, backup):
                st = item.stat()
                self.assertEqual((st.st_uid, st.st_gid, st.st_mode & 0o777), (1234, 1235, 0o640))

    def test_repeated_unprivileged_update_as_owner(self):
        for data in (b"new1new2", b"v002v003"):
            self.run_install(data=data, user=1234, group=1235, extra_groups=[])
        self.assertEqual(self.files[0].read_bytes(), b"v002")
        self.assertEqual(Path(str(self.files[0]) + ".feldjaeger.prev").read_bytes(), b"new1")

    def test_denied_and_short_input(self):
        self.run_install(23, user=2222, group=2222, extra_groups=[])
        self.run_install(21, data=b"new1n")
        self.assertEqual([p.read_bytes() for p in self.files], [b"old", b"old"])

    def test_symlink(self):
        self.files[1].unlink()
        self.files[1].symlink_to(self.files[0])
        self.run_install(22)
        self.assertEqual(self.files[0].read_bytes(), b"old")

    def test_second_replace_failure(self):
        self.script = self.script.replace(
            "os.replace(name, name, src_dir_fd=stage)",
            'if changed: raise OSError("injected")\n            os.replace(name, name, src_dir_fd=stage)',
        )
        self.run_install(25)
        self.assertEqual([p.read_bytes() for p in self.files], [b"old", b"old"])
        self.assertEqual(Path(str(self.files[0]) + ".feldjaeger.prev").read_bytes(), b"old")
        self.files[0].unlink()
        self.run_install(25)
        self.assertFalse(self.files[0].exists())

    def test_download_stream(self):
        curl = self.root / "curl"
        curl.write_text('#!/bin/sh\nfor url do :; done\nprintf "%s" "$url"\n')
        curl.chmod(0o755)
        result = subprocess.run(
            [sys.executable, "-I", "-c", DOWNLOAD.replace("/usr/bin/python3", sys.executable),
             self.script, TARGET, "direct", "first", "second"],
            env={"PATH": str(self.root)},
        )
        self.assertEqual(result.returncode, 0)
        self.assertEqual([p.read_bytes() for p in self.files], [b"first", b"second"])
        # A refused sudo command must not fall through to a direct write.
        sudo = self.root / "sudo"
        sudo.write_text('#!/bin/sh\n[ "$1" = "-S" ] && [ "$4" = "--" ] || exit 99\nexit 1\n')
        sudo.chmod(0o755)
        result = subprocess.run(
            [sys.executable, "-I", "-c", DOWNLOAD.replace("/usr/bin/sudo", str(sudo)),
             self.script, TARGET, "sudo", "A", "B"],
            env={"PATH": str(self.root)},
        )
        self.assertEqual(result.returncode, 1)
        self.assertEqual([p.read_bytes() for p in self.files], [b"first", b"second"])

    def test_sudo_prompt_and_cached_authentication(self):
        sudo = self.root / "sudo"
        sudo.write_text("""#!/bin/sh
if [ "$CACHED" != "yes" ]; then
    printf '%s' "$3" >&2
    IFS= read -r password || exit 1
    if [ "$password" != " test value " ]; then
        printf '%s' "$3" >&2
        IFS= read -r again && exit 99
        exit 1
    fi
fi
shift 4
exec "$@"
""")
        sudo.chmod(0o755)
        code = DOWNLOAD.replace("/usr/bin/sudo", str(sudo)).replace("/usr/bin/python3", sys.executable)

        def attempt(password, expected, cached="no"):
            result = subprocess.run(
                [sys.executable, "-I", "-c", code, self.script, TARGET,
                 "password" if password else "sudo", "first", "second"],
                env={"PATH": str(self.root), "CACHED": cached},
                input=password, timeout=10,
            )
            self.assertEqual(result.returncode, expected)

        # curl is deliberately absent until authentication succeeds.
        attempt(b"", 28)
        attempt(b"incorrect\n", 29)
        self.assertEqual([p.read_bytes() for p in self.files], [b"old", b"old"])
        curl = self.root / "curl"
        curl.write_text('#!/bin/sh\nfor url do :; done\nprintf "%s" "$url"\n')
        curl.chmod(0o755)
        attempt(b" test value \n", 0)
        attempt(b"unused\n", 0, "yes")
        attempt(b"", 0, "yes")
        self.assertEqual([p.read_bytes() for p in self.files], [b"first", b"second"])


if __name__ == "__main__":
    unittest.main()
