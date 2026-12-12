"""Verify title isolation on the executable's loopback SCE-RT listener."""

import re
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def rt_message(kind, payload):
    return struct.pack("<BH", kind, len(payload)) + payload


def requests(app_id):
    # Synthetic Omega Strain connect framing, not a capture of the UYA wire protocol.
    connect = bytes((1, 8, 0x84, 0, 0)) + struct.pack("<I", app_id) + bytes(68)
    session_begin = bytes((1, 3)) + b"sb".ljust(0x18, b"\0") + struct.pack("<I", 1)
    return rt_message(0x00, connect) + rt_message(0x0B, session_begin)


def read_message(client):
    header = client.read(3)
    assert len(header) == 3, "missing or truncated SCE-RT header"
    kind, length = struct.unpack("<BH", header)
    payload = client.read(length)
    assert len(payload) == length, "truncated SCE-RT response"
    return kind, payload


def exercise(port):
    endpoint = ("127.0.0.1", port)
    with socket.create_connection(endpoint, timeout=3) as client:
        client.sendall(requests(10472))
        try:
            reply = client.recv(1)
        except ConnectionResetError:
            reply = b""
        assert not reply, "Unimplemented app ID 10472 received a response from the original listener"

    for app_id in (10684, 10683, 10411):
        with socket.create_connection(endpoint, timeout=3) as client:
            client.sendall(requests(app_id))
            with client.makefile("rb") as wire:
                first_kind, _ = read_message(wire)
                if first_kind == 0x06:  # UYA sends ServerCryptKeyGame (0x06) before ServerConnectAccept (0x07)
                    first_kind, _ = read_message(wire)
                assert first_kind == 0x07, f"app ID {app_id} did not receive RT ConnectAccept"
                assert read_message(wire)[0] == 0x1A, f"app ID {app_id} did not receive RT ConnectComplete"
                kind, payload = read_message(wire)
                assert (kind, len(payload), payload[:2]) == (0x0A, 0x32, bytes((1, 4))), (
                    f"app ID {app_id} did not receive MediusSessionBeginResponse"
                )
                assert struct.unpack_from("<i", payload, 2 + 0x18)[0] == 0, f"app ID {app_id} SessionBegin failed"


def main(binary):
    with tempfile.TemporaryDirectory(prefix="openmedius-rt-") as data:
        log_path = Path(data) / "stdout.txt"
        with log_path.open("w", encoding="utf-8") as log, subprocess.Popen(
            [binary, "--data-dir", data, "--bind", "127.0.0.1", "--port", "0",
             "--original-port", "any", "--nat-port", "off", "--run-seconds", "20"],
            stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT, text=True,
        ) as process:
            try:
                deadline = time.monotonic() + 8
                while True:
                    output = log_path.read_text(encoding="utf-8")
                    listening = re.search(r"original clients \(SCE-RT, unencrypted only\): TCP 127\.0\.0\.1:(\d+)", output)
                    if listening:
                        break
                    assert process.poll() is None and time.monotonic() < deadline, output
                    time.sleep(0.05)

                exercise(int(listening[1]))
                process.stdin.write("quit\n")
                process.stdin.close()
                assert process.wait(timeout=5) == 0, log_path.read_text(encoding="utf-8")
                output = log_path.read_text(encoding="utf-8")
                assert "no original-client protocol handler for socom2 (application ID 10472)" in output, output
                assert output.count("-> Medius 3 ") == 3, output
            finally:
                if process.poll() is None:
                    process.kill()


if __name__ == "__main__":
    main(sys.argv[1])
