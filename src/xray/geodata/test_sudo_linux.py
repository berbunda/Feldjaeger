"""Integration check for a disposable Debian container with a test sudo user."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def main():
    directory = Path(__file__).parent
    download = (directory / "download.py").read_text().replace("/usr/bin/python3", sys.executable)
    installer = (directory / "install.py").read_text()
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        base.chmod(0o755)
        assets = base / "usr/local/share/xray"
        assets.mkdir(parents=True)
        sandbox = installer.replace('os.chdir("/")', 'os.chdir(' + repr(tmp) + ')')
        assert sandbox != installer
        curl = base / "curl"
        curl.write_text('#!/bin/sh\nfor url do :; done\nprintf "%s" "$url"\n')
        curl.chmod(0o755)
        for password, expected in [(b"", 28), (b"wrong\n", 29), (b"container-test-only\n", 0)]:
            result = subprocess.run(
                ["runuser", "-u", "tester", "--", sys.executable, "-I", "-c",
                 download, sandbox, "/usr/local/share/xray", "password" if password else "sudo",
                 "first", "second"],
                env={**os.environ, "PATH": tmp + ":" + os.environ["PATH"]},
                input=password, timeout=20,
            )
            assert result.returncode == expected, (result.returncode, expected)
        assert (assets / "geoip.dat").read_bytes() == b"first"
        assert (assets / "geosite.dat").read_bytes() == b"second"
        print("Real sudo prompt and password accepted in isolated container")


if __name__ == "__main__":
    main()
