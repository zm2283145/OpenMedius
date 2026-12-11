"""Verify the public shared listener and private Horizon handoff on real TCP sockets."""

import concurrent.futures
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import socket
import struct
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parents[1]
WIRE = runpy.run_path(str(ROOT / "tools" / "deploy" / "uya" / "check-login.py"))
FIXTURES = (ROOT / "tests" / "online_server_tests.cpp").read_text(encoding="utf-8")


def key_fixture(name):
    literal = FIXTURES.split(f"k{name}KeyText =", 1)[1].split(";", 1)[0]
    return "".join(json.loads(s) for s in re.findall(r'"(?:\\.|[^"\\])*"', literal))


def key_part(key, field):
    if key.startswith("{"):
        return int(json.loads(key)[field], 16)
    return int(re.search(rf"^{field}=(0x[0-9a-f]+)$", key, re.M)[1], 16)


def relay_mock(listener, secret, source_ip, app_id):
    def digest(data):
        return hmac.digest(secret, data, hashlib.sha256)

    with listener.accept()[0] as upstream:
        upstream.settimeout(4)
        challenge = secrets.token_bytes(16)
        upstream.sendall(challenge[:5])
        time.sleep(0.06)
        upstream.sendall(challenge[5:])
        wire = WIRE["Client"](upstream)
        try:
            header = wire.read(116)
            assert header[:4] == socket.inet_aton(source_ip), "gateway lost the original client address"
            mac = digest(b"OpenMedius-UYA-Handoff-v1" + challenge + header[:84])
            assert hmac.compare_digest(mac, header[84:]), "gateway header proof failed"
            seed = b"OpenMedius-UYA-Key-v1" + challenge + header[4:20]
            pad = digest(seed + b"\0") + digest(seed + b"\1")
            wire.key = bytes(a ^ b for a, b in zip(header[20:84], pad))
            connect = wire.expect(0x00)
            assert struct.unpack_from("<i", connect, 5)[0] == app_id, "gateway lost or misrouted the TCP connect"
            upstream.sendall(b"\x07\x01\x00\x01\x1a\x02\x00\x01\x00")
            assert wire.expect(0x05) == b"\xa5", "gateway did not relay traffic after connect"
            wire.send(0x05, b"\xa5")
        finally:
            wire.reader.close()


def open_listener():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    listener.settimeout(5)
    return listener


def frontend(port, source_ip):
    return socket.create_connection(("127.0.0.1", port), timeout=5, source_address=(source_ip, 0))


def exercise(original, lobby, backends, secret):
    server_n = key_part(key_fixture("Server"), "n")
    client_n = key_part(key_fixture("Client"), "n")
    client_d = key_part(key_fixture("Client"), "d")
    # Linux's full loopback subnet lets the backend distinguish forwarded identity
    # from the outbound transport's own 127.0.0.1 source address.
    source_ip = "127.0.0.1" if os.name == "nt" else "127.0.0.9"
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as workers:
        futures = []
        for port, listener, app in zip((original, lobby), backends, (10684, 10683)):
            futures.append(workers.submit(relay_mock, listener, secret, source_ip, app))
            with frontend(port, source_ip) as sock:
                wire = WIRE["Client"](sock)
                try:
                    wire.connect(app, server_n, client_n, client_d)
                    wire.send(0x05, b"\xa5")
                    assert wire.expect(0x05) == b"\xa5"
                finally:
                    wire.reader.close()
        for future in futures:
            future.result()

    with frontend(original, source_ip) as sock:
        wire = WIRE["Client"](sock)
        try:
            wire.connect(10411, server_n, client_n, client_d)
            wire.send(0x0B, b"\x01\x03" + b"session".ljust(24, b"\0") + struct.pack("<I", 1))
            response = wire.expect(0x0A, b"\x01\x04")
            assert struct.unpack_from("<i", response, 24)[0] == 0, "native Omega Strain session begin regressed"
        finally:
            wire.reader.close()

    with frontend(original, source_ip) as sock:
        payload = b"\x01\x08\x01" + struct.pack("<HI", 1, 10684) + bytes(64)
        sock.sendall(struct.pack("<BH", 0, len(payload)) + payload)
        assert not sock.recv(1), "unencrypted UYA connect was handed off"


def main(binary):
    secret = secrets.token_bytes(32)
    with tempfile.TemporaryDirectory(prefix="openmedius-shared-mas-") as directory, \
            open_listener() as backend_mas, open_listener() as backend_mls:
        root = Path(directory)
        with open_listener() as reserved:
            lobby_port = reserved.getsockname()[1]
        (root / "settings.txt").write_text(
            f"uya_backend_mas_port={backend_mas.getsockname()[1]}\n"
            f"uya_backend_mls_port={backend_mls.getsockname()[1]}\n"
            f"uya_lobby_port={lobby_port}\n", encoding="ascii",
        )
        (root / "key.json").write_text(key_fixture("Server"), encoding="ascii")
        (root / "handoff.bin").write_bytes(secret)
        (root / "handoff.bin").chmod(0o600)
        log_path = root / "stdout.txt"
        with log_path.open("w", encoding="utf-8") as log, subprocess.Popen(
            [binary, "--data-dir", directory, "--config", "settings.txt", "--bind", "127.0.0.1",
             "--port", "0", "--original-port", "any", "--original-rt-key", "key.json",
             "--nat-port", "off", "--run-seconds", "20"],
            env=dict(os.environ, OPENMEDIUS_UYA_HANDOFF_SECRET_FILE=str(root / "handoff.bin")),
            stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT, text=True,
        ) as process:
            try:
                deadline = time.monotonic() + 8
                while True:
                    output = log_path.read_text(encoding="utf-8")
                    listening = re.search(r"original clients \(SCE-RT, encrypted or unencrypted\): "
                                          r"TCP 127\.0\.0\.1:(\d+)", output)
                    if listening:
                        break
                    assert process.poll() is None and time.monotonic() < deadline, output
                    time.sleep(0.05)
                exercise(int(listening[1]), lobby_port, (backend_mas, backend_mls), secret)
                process.stdin.write("quit\n")
                process.stdin.close()
                assert process.wait(timeout=5) == 0
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=5)


if __name__ == "__main__":
    main(sys.argv[1])
