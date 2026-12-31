"""Compare configuration acceptance. Never emit Xray output or credentials."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def run(binary, *args):
    return subprocess.run([binary, *args], capture_output=True, timeout=15)


def check(binary, version, modern):
    assert run(binary, "version").stdout.startswith(f"Xray {version} ".encode())
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        main = folder / "base.json"
        main.write_text("{}", encoding="utf-8")
        for name in (".json", "A.JSON", "b.YmL"):
            other = folder / name
            other.write_text('{"broken": [', encoding="utf-8")
            result = run(binary, "run", "-test", "-confdir", folder)
            assert (result.returncode != 0) == modern, (version, name)
            other.unlink()
        (folder / "sub.json").mkdir()
        if modern:
            assert run(binary, "run", "-test", "-confdir", folder).returncode == 0
        node = {"listen": "127.0.0.1", "port": 10443, "protocol": "vless",
                "settings": {"decryption": "none", "clients": [{"id": "test"}]}}
        root = {"inbounds": [node], "outbounds": [{"protocol": "freedom", "tag": "direct"}]}

        def accepts():
            main.write_text(json.dumps(root), encoding="utf-8")
            return run(binary, "run", "-test", "-c", main).returncode == 0

        for kind in ("sudoku", "tsudoku"):
            layer = {"type": kind, "settings": {"password": "00000000-0000-0000-0000-000000000000"}}
            node["streamSettings"] = {"network": "raw", "finalmask": {"tcp": [layer]}}
            assert accepts() == (modern == (kind == "tsudoku")), (version, kind)
        del node["streamSettings"]
        for suffix, valid in (("0123", True), ("zzzz", not modern)):
            node["settings"]["clients"][0]["id"] = "test:" + suffix
            assert accepts() == valid, (version, "route suffix")
        node["settings"]["clients"][0]["id"] = "test"
        for levels, valid in (("0,2-3", True), ("65536", not modern)):
            root["routing"] = {"rules": [{"type": "field", "network": "tcp",
                                          "userLevel": levels, "outboundTag": "direct"}]}
            assert accepts() == valid, (version, "userLevel", levels)
    print(version, "OK")


if __name__ == "__main__":
    check(sys.argv[1], "26.12.22", False)
    check(sys.argv[2], "26.12.31", True)
