"""Compare local Xray builds. Pass the paths to 26.11.9 and 26.12.22, in order."""
import json
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HOST = "127.0.0.1"


def listener():
    sock = socket.socket()
    sock.bind((HOST, 0))
    sock.listen()
    sock.settimeout(2)
    return sock


def check(exe, *args):
    result = subprocess.run([exe, *args], capture_output=True, timeout=10, check=True)
    return result.stdout


def probe(exe, case):
    with listener() as sink, tempfile.TemporaryDirectory() as folder:
        target = sink.getsockname()[1]
        with listener() as inbound, listener() as control:
            port = inbound.getsockname()[1]
            api = f"{HOST}:{control.getsockname()[1]}"
        settings = {}
        outbound = dict(protocol="freedom", tag="direct", settings=settings)
        if case in ("block", "both"):
            settings["finalRules"] = [dict(action="block", blockDelay=0)]
        if case == "both":
            settings["firewall"] = []
        if case in ("off", "mux", "multiplex"):
            outbound.update(protocol="vless", mux=dict(enabled=case == "mux"))
            settings.update(address=HOST, port=target, encryption="none",
                            id="00000000-0000-4000-8000-000000000001")
            if case == "multiplex":
                settings["multiplex"] = dict(maxInnerConns=8)
        cfg = dict(inbounds=[dict(protocol="tunnel", listen=HOST, port=port,
                                   settings=dict(address=HOST, port=target))],
                   outbounds=[outbound], stats={},
                   api=dict(tag="api", listen=api, services=["HandlerService", "StatsService"]))
        path = Path(folder) / "config.json"
        path.write_text(json.dumps(cfg), encoding="utf-8")
        check(exe, "run", "-test", "-c", path)
        proc = subprocess.Popen([exe, "run", "-c", path], stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        try:
            time.sleep(0.35)
            for _ in range(5):
                if proc.poll() is not None:
                    raise RuntimeError("local Xray stopped")
                try:
                    client = socket.create_connection((HOST, port), timeout=1)
                    break
                except (ConnectionRefusedError, TimeoutError):
                    time.sleep(0.1)
            else:
                raise TimeoutError("local Xray startup")
            with client:
                if case == "open":
                    for method in ("lsi", "statsquery"):
                        check(exe, "api", method, "-s", api)
                client.sendall(b"hello")
                try:
                    conn, _ = sink.accept()
                except TimeoutError:
                    if proc.poll() is not None:
                        raise RuntimeError("local Xray stopped")
                    return "blocked"
                with conn:
                    conn.settimeout(2)
                    # VLESS command follows version, UUID and length-prefixed addons.
                    data = bytearray()
                    while True:
                        part = conn.recv(1024)
                        if not part:
                            raise EOFError("truncated request")
                        data.extend(part)
                        if data == b"hello":
                            return "delivered"
                        if len(data) >= 18 and len(data) > 18 + data[17]:
                            return {1: "TCP", 3: "Mux"}[data[18 + data[17]]]
        finally:
            proc.terminate()
            proc.wait(timeout=5)


if __name__ == "__main__":
    cases = ("open", "block", "both", "off", "mux", "multiplex")
    expected = {
        "26.11.9": ("delivered", "blocked", "blocked", "TCP", "Mux", "TCP"),
        "26.12.22": ("delivered", "blocked", "delivered", "TCP", "TCP", "Mux"),
    }
    for (version, outcomes), binary in zip(expected.items(), sys.argv[1:], strict=True):
        if not check(binary, "version").startswith(f"Xray {version} ".encode()):
            raise ValueError(f"Expected Xray {version}")
        for command in [("uuid",), ("x25519",), ("mlkem768",), ("tls", "cert")]:
            if not check(binary, *command):
                raise ValueError("Empty generator output")
        for name, outcome in zip(cases, outcomes, strict=True):
            actual = probe(binary, name)
            print(version, name, actual)
            if actual != outcome:
                raise ValueError(f"Expected {outcome}")
