#!/usr/bin/env python3
"""Exercise a lab's legacy MAS login, authenticated MLS handoff, and optional menu text."""

import argparse
import hashlib
import json
import re
import secrets
import socket
import struct
from pathlib import Path


def rt_hash(data, context):
    return (int.from_bytes(hashlib.sha1(data).digest()[:4], "little") & 0x1FFFFFFF) | (context << 29)


def rc_crypt(key, salt, data, decode=False):
    state = list(range(255, -1, -1))
    for seed, step in ((salt.to_bytes(4, "little"), 5), (key, 3)):
        j = 0
        for n in range(256):
            i = (n * step) & 255
            j = (j + seed[n % len(seed)] + state[i]) & 255
            state[i], state[j] = state[j], state[i]
    i = j = 0
    result = bytearray()
    for byte in data:
        i = (i + 5) & 255
        j = (j + state[i]) & 255
        old = state[i]
        state[i], state[j] = state[j], state[i]
        transformed = byte ^ state[(state[i] + old) & 255]
        j = (j + state[transformed if decode else byte]) & 255
        result.append(transformed)
    return bytes(result)


class Client:
    def __init__(self, sock):
        self.sock = sock
        self.reader = sock.makefile("rb")
        self.key = None

    def read(self, length):
        data = self.reader.read(length)
        if len(data) != length:
            raise RuntimeError("The lab closed early")
        return data

    def receive(self):
        kind, length = struct.unpack("<BH", self.read(3))
        salt = struct.unpack("<I", self.read(4))[0] if kind & 128 and length else None
        return kind & 127, salt, self.read(length)

    def send(self, kind, payload):
        salt = rt_hash(payload, 3)
        self.sock.sendall(struct.pack("<BHI", kind | 128, len(payload), salt) +
                          rc_crypt(self.key, salt, payload))

    def expect(self, kind, header=b""):
        fragments = bytearray()
        fragment_shape = None
        fragment_index = 0
        for _ in range(12):
            received, salt, data = self.receive()
            if salt is not None:
                data = rc_crypt(self.key, salt, data, decode=True)
                if rt_hash(data, 3) != salt:
                    raise RuntimeError("SCERT response integrity check failed")
            if received == kind == 0x0A and data.startswith(b"\x00\x02" + header[:2]) and len(header) >= 2:
                # Large server app replies (including announcements) use DME packet fragments.
                size, count, index, group, total, offset = struct.unpack_from("<HHHB3xii", data, 4)
                chunk = data[22:]
                if fragment_shape is None:
                    fragment_shape = count, total
                if (group != 0 or not 1 <= count <= 12 or not 0 < total <= 8192
                        or fragment_shape != (count, total) or index != fragment_index
                        or offset != len(fragments) or not 0 < size == len(chunk)
                        or offset + size > total):
                    raise RuntimeError("Invalid server app fragment sequence")
                fragments.extend(chunk)
                fragment_index += 1
                if fragment_index < count:
                    continue
                if len(fragments) != total:
                    raise RuntimeError("Incomplete fragmented server app response")
                data = data[2:4] + fragments
            if received == kind and data.startswith(header):
                return data[len(header):]
        raise RuntimeError(f"No response for SCERT type {kind:#04x} and app header {header.hex()}")

    def connect(self, app, server_n, client_n, client_d, target=1, credentials=b"", expected_peer_ip=None):
        public = client_n.to_bytes(64, "little")
        cipher = pow(client_n, 17, server_n).to_bytes(64, "little")
        self.sock.sendall(struct.pack("<BHI", 0x92, 64, rt_hash(public, 7)) + cipher)
        kind, salt, data = self.receive()
        if kind != 0x13 or salt is None or len(data) != 64:
            raise RuntimeError("The lab did not complete the first SCERT key exchange")
        key = pow(int.from_bytes(data, "little"), client_d, client_n)
        for candidate in (key, (key + client_n) % (1 << 512)):
            self.key = candidate.to_bytes(64, "little")
            if rt_hash(self.key, 7) == salt:
                break
        else:
            raise RuntimeError("The lab returned an invalid SCERT session key")
        self.send(0x00, b"\x01\x08\x01" + struct.pack("<HI", target & 0xFFFF, app) + bytes(64) + credentials)
        accept = self.expect(0x07)
        if expected_peer_ip is not None and accept[7:23].split(b"\0", 1)[0].decode("ascii") != expected_peer_ip:
            raise RuntimeError("Horizon did not see the original client address")
        self.expect(0x1A)


def text(value, size):
    return value.encode("ascii").ljust(size, b"\0")


def check_menu(mls, app, session_key, expected):
    eula_title = expected.get("UyaEulaTitle", "OpenMedius UYA Test Terms")
    eula_body = expected.get("UyaEulaBody", "This is an unofficial community test server. Use a unique test password. "
                             "Do not cheat, harass players, or disrupt matches. Test accounts and progress may be reset.")
    announcement_title = expected.get("UyaAnnouncementTitle", "Welcome to OpenMedius UYA")
    announcement_body = expected.get("UyaAnnouncementBody", "Two-player online matches are working in staging. "
                                     "Please report menu errors with the exact message and the screen where it appeared.")
    eula = f"{eula_title}\n{eula_body}" if eula_title else eula_body
    announcement = f"{announcement_title}\n{announcement_body}\n" if announcement_title else announcement_body

    def request(code, response_code, name, value):
        message_id = text(name, 21)
        mls.send(0x0B, bytes((1, code)) + message_id + session_key + bytes(2) + struct.pack("<i", value))
        reply = mls.expect(0x0A, bytes((1, response_code)) + message_id)
        if struct.unpack_from("<i", reply, 3)[0] != 0:
            raise RuntimeError(f"MLS menu request {name} failed for {app}")
        return reply[7:]

    policy = request(0x47, 0x48, "smoke-policy", 0)
    if policy[:256].split(b"\0", 1)[0] != eula.encode("ascii") or policy[256:257] != b"\x01":
        raise RuntimeError(f"MLS did not return the expected full EULA and end marker for {app}")
    for code, name in ((0x4B, "smoke-notice"), (0x4C, "smoke-notices")):
        notice = request(code, 0x4D, name, app)
        if (struct.unpack_from("<i", notice)[0] != 1
                or notice[4:1004].split(b"\0", 1)[0] != announcement.encode("ascii")
                or notice[1004:1005] != b"\x01"):
            raise RuntimeError(f"MLS did not return the expected full announcement and end marker for {app}")


def check_empty_roster(mls, app, session_key):
    # Horizon uses hyphens to delimit its internal DME create correlation ID.
    create_id = text("smokeCreateRoom", 21)
    mls.send(0x0B, b"\x01\xf4" + create_id + session_key + bytes(2)
             + struct.pack("<4i", app, 2, 2, 0)
             + text("Smoke " + secrets.token_hex(4), 64) + bytes(64)
             + struct.pack("<7i", 0, 0, 0, 0, 0, 4, 1))
    created = mls.expect(0x0A, b"\x01\x1e" + create_id)
    status, world = struct.unpack_from("<ii", created, 3)
    if status != 0 or world <= 0:
        raise RuntimeError(f"MLS could not create the empty test room for {app}: {status}")
    roster_id = text("smoke-empty-roster", 21)
    mls.send(0x0B, b"\x01\x2f" + roster_id + session_key + bytes(2) + struct.pack("<i", world))
    roster = mls.expect(0x0A, b"\x01\x30" + roster_id)
    if len(roster) != 307 or struct.unpack_from("<i", roster, 3)[0] != 1 or roster[303] != 1:
        raise RuntimeError(f"MLS did not terminate the empty roster with MediusNoResult for {app}")


def login(host, expected_ip, source, tests, *, expected_menu=None, verify_empty_roster=False,
          mas_port=10075, lobby_port=10078, source_ip=None, expected_peer_ip=None, credentials=None):
    csharp = (source / "Server.Medius/Config/ServerSettings.cs").read_text(encoding="utf-8-sig")
    server_n = int(re.search(r"DefaultKey.*?new BigInteger\(\"(\d+)\"", csharp, re.S)[1])
    key_text = tests.read_text().split("kClientKeyText =", 1)[1].split(";", 1)[0].replace("\\", "")
    client_n = int(re.search(r'"n": "(0x[0-9a-f]+)"', key_text)[1], 16)
    client_d = int(re.search(r'"d": "(0x[0-9a-f]+)"', key_text)[1], 16)
    username, password = credentials or ("lab" + secrets.token_hex(5), secrets.token_hex(12))
    accounts = set()
    worlds = set()
    source_address = (source_ip, 0) if source_ip else None
    expected_peer_ip = expected_peer_ip or source_ip
    for app in (10684, 10683):
        with socket.create_connection((host, mas_port), timeout=8, source_address=source_address) as sock:
            mas = Client(sock)
            mas.connect(app, server_n, client_n, client_d, expected_peer_ip=expected_peer_ip)
            mas.send(0x0B, b"\x01\x03" + text("smoke-session", 21) + bytes(3) + struct.pack("<I", 1))
            session = mas.expect(0x0A, b"\x01\x04")
            if struct.unpack_from("<i", session, 24)[0] != 0:
                raise RuntimeError(f"MAS session begin failed for {app}")
            if app == 10683:
                mas.send(0x0B, b"\x01\x07" + text("smoke-denied", 21) + session[28:45] +
                         text(username, 32) + text(secrets.token_hex(12), 32))
                denied = mas.expect(0x0A, b"\x01\x08")
                if struct.unpack_from("<i", denied, 24)[0] != -978:
                    raise RuntimeError("The PAL endpoint did not reject an incorrect password for the US account")
            mas.send(0x0B, b"\x01\x07" + text("smoke-login", 21) + session[28:45] +
                     text(username, 32) + text(password, 32))
            reply = mas.expect(0x0A, b"\x01\x08")
            status, account, _, world = struct.unpack_from("<iiii", reply, 24)
            if status != 0 or account == 0:
                raise RuntimeError(f"MAS account login failed for {app}: {status}")
            address = reply[48:64].split(b"\0", 1)[0].decode("ascii")
            if address != expected_ip or struct.unpack_from("<I", reply, 64)[0] != lobby_port:
                raise RuntimeError("MAS advertised the wrong lobby endpoint")
            handoff = reply[-34:]
            if len(handoff) != 34 or not handoff[0] or not handoff[17]:
                raise RuntimeError("MAS did not provide both lobby credentials")
            mas.reader.close()
        with socket.create_connection((host, lobby_port), timeout=6, source_address=source_address) as sock:
            mls = Client(sock)
            mls.connect(app, server_n, client_n, client_d, world, handoff, expected_peer_ip=expected_peer_ip)
            if expected_menu is not None:
                check_menu(mls, app, handoff[:17], expected_menu)
            if verify_empty_roster:
                check_empty_roster(mls, app, handoff[:17])
            mls.send(0x0B, b"\x01\x15" + text("smoke-logout", 21) + handoff[:17])
            logout = mls.expect(0x0A, b"\x01\x16")
            if struct.unpack_from("<i", logout, 24)[0] != 0:
                raise RuntimeError(f"MLS logout failed for {app}")
            mls.reader.close()
        accounts.add(account)
        worlds.add(world)
        print(f"UYA {app}: authenticated and accepted by the advertised MLS", flush=True)
        if expected_menu is not None:
            print(f"UYA {app}: EULA and both announcement requests returned the expected full text", flush=True)
        if verify_empty_roster:
            print(f"UYA {app}: received explicit completion for an empty room roster", flush=True)
    if len(worlds) != 1 or len(accounts) != 1:
        raise RuntimeError("The two UYA region IDs received different accounts or lobby worlds")
    print("Both UYA region IDs shared the account and lobby world; an incorrect password was rejected", flush=True)
    return next(iter(accounts))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host")
    parser.add_argument("expected_ip")
    parser.add_argument("source", type=Path)
    parser.add_argument("tests", type=Path)
    parser.add_argument("--check-menu", action="store_true", help="verify the default EULA and announcement text")
    parser.add_argument("--menu-file", type=Path, help="verify the EULA and announcement against a control JSON file")
    parser.add_argument("--check-empty-roster", action="store_true", help="create temporary empty rooms in an isolated match lab")
    parser.add_argument("--mas-port", type=int, default=10075)
    parser.add_argument("--lobby-port", type=int, default=10078)
    parser.add_argument("--source-ip", help="bind a local source address and check Horizon receives that address")
    parser.add_argument("--expected-peer-ip", help="assert the source IPv4 Horizon receives, including across NAT")
    args = parser.parse_args()
    expected_menu = (json.loads(args.menu_file.read_text(encoding="utf-8")) if args.menu_file
                     else {} if args.check_menu else None)
    login(args.host, args.expected_ip, args.source, args.tests, expected_menu=expected_menu,
          verify_empty_roster=args.check_empty_roster, mas_port=args.mas_port, lobby_port=args.lobby_port,
          source_ip=args.source_ip, expected_peer_ip=args.expected_peer_ip)
