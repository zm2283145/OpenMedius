"""Opt-in loopback test. Requires the two stock ports to be free."""

import http.client
import struct
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from contextlib import closing
from pathlib import Path

from shared_medius_test import WIRE, frontend, key_fixture, key_part


HOST = "127.0.0.1"
HELLO = struct.pack("<B8HI", 0x24, 18, 1, 113, 3, 0x600, 0x400, 1, 0, 0)
START = "/SPYWARSGPS_SVML/"


class CombatOps(WIRE["Client"]):
    # Reuse the synthetic client's security exchange, changing only the connect and ready framing.
    def send(self, kind, payload):
        if kind == 0:
            payload = struct.pack("<I", 1) + payload[5:]
        super().send(kind, payload)

    def expect(self, kind, header=b""):
        if kind == 0x1A:
            self.send(0x21, bytes(2))
        return super().expect(kind, header)

    def start(self, app):
        self.sock.sendall(HELLO)
        assert self.expect(0x25) == b"\x71\0\1\0"
        self.connect(app, key_part(key_fixture("Server"), "n"), key_part(key_fixture("Client"), "n"),
                     key_part(key_fixture("Client"), "d"))


def page():
    with frontend(10070, HOST) as sock:
        sock.sendall(f"GET {START}? HTTP/1.0\r\nHost: {HOST}\r\nCookie: private-marker\r\n\r\n".encode())
        with http.client.HTTPResponse(sock) as response:
            response.begin()
            assert response.status == 200 and response.getheader("Content-Type") == "text/svml"
            body = response.read()
            assert len(body) == int(response.getheader("Content-Length"))
            root = ET.fromstring(body)
            assert root.tag == "SVML" and root.find("BROWSER_INIT").get("name") == "init"
            assert root.find("DATA[@name='homeURI']").get("value") == f"http://{HOST}:10070{START}home"
    with closing(http.client.HTTPConnection(HOST, 10070, timeout=2)) as client:
        client.request("GET", START + "home")
        response = client.getresponse()
        assert response.status == 200 and response.getheader("Content-Type") == "text/svml"
        home = ET.fromstring(response.read())
        assert home.tag == "SVML" and home.find("BROWSER_INIT") is None
    with closing(http.client.HTTPConnection(HOST, 10070, timeout=2)) as client:
        client.request("POST", START, b"private-marker")
        assert client.getresponse().status == 405


def exercise(app):
    mid = b"private-marker".ljust(21, b"\0")
    with frontend(10071, HOST) as sock:
        wire = CombatOps(sock)
        with closing(wire.reader):
            wire.start(app)
            wire.send(11, b"\1\xc8" + mid + bytes(3) + struct.pack("<III", 0x37c, 0, 0))
            url = f"http://{HOST}:10070{START}".encode() + b"\0"
            assert wire.expect(10, b"\4\x1e") == mid + bytes([len(url)]) + url
            universe = wire.expect(10, b"\4\x11")
            assert struct.unpack_from("<I", universe, 0x121)[0] == 10071
    with frontend(10071, HOST) as sock:
        wire = CombatOps(sock)
        with closing(wire.reader):
            wire.start(app)
            wire.send(11, b"\4\x27" + mid + bytes(19))
            key = wire.expect(10, b"\1\4")[28:45]
            wire.send(11, b"\4\x7b" + mid + key + bytes(18))
            assert wire.expect(10, b"\1\xa4")[24:] == bytes(4)
            wire.send(11, b"\4\x0a" + mid + key + bytes(39))
            page()
            for which in (0, 1):
                wire.send(11, b"\1\x47" + mid + key + bytes(2) + struct.pack("<I", which))
                policy = wire.expect(10, b"\1\x48")
                assert policy[24:28] == bytes(4) and policy[28] and policy[0x11c] == 1
            wire.send(11, b"\4\x58" + mid + key + struct.pack("<I", 4) + b"test")
            assert struct.unpack_from("<i", wire.expect(10, b"\4\x59"), 21)[0] < 0


def run(binary, keyed):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        args = [binary, "sfco-prelogin", "--bind", HOST, "--run-seconds", "4"]
        if keyed:
            (root / "fixture").write_text(key_fixture("Server"), encoding="ascii")
            args.extend(["--original-rt-key", "fixture"])
        with subprocess.Popen(args, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) as proc:
            try:
                assert proc.stdout.readline().strip() == "pre-login ready"
                if keyed:
                    for app in (21064, 21074):
                        exercise(app)
                else:
                    with frontend(10071, HOST) as sock:
                        sock.sendall(HELLO)
                        try:
                            assert not sock.recv(1)
                        except ConnectionResetError:
                            pass
                    page()
                output = proc.communicate(timeout=7)[0].splitlines()
                assert proc.returncode == 0 and output[-1] == "pre-login stopped"
                if keyed:
                    stages = ["TCP connected", "hello started", "hello accepted", "secure transport established",
                              "application connected"]
                    assert output[:-1] == (stages + ["universe sent"] + stages + ["session begun",
                        "localization accepted", "SVML sent", "SVML sent", "web request refused", "policy sent",
                        "policy sent", "login denied"]) * 2
                else:
                    assert output[:-1] == ["transport key not configured: hello observation only", "TCP connected",
                        "hello started", "stopped: transport key not configured", "SVML sent", "SVML sent", "web request refused"]
                assert set(root.iterdir()) == ({root / "fixture"} if keyed else set())
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()


if __name__ == "__main__":
    binary = Path(sys.argv[1]).resolve()
    for address in ("0.0.0.0", "192.0.2.1", "localhost"):
        assert subprocess.run([binary, "sfco-prelogin", "--bind", address], timeout=2, capture_output=True).returncode != 0
    run(binary, False)
    run(binary, True)
    print("PASS: isolated pre-login stages and HTTP; both synthetic regions; login denied")
