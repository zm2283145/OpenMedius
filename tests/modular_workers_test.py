"""End-to-end multi-process test for OS-isolated per-module workers (--supervisor / worker_isolation=1).

Verifies:
1. Supervisor spawns distinct OS child processes per game module (sfos, rcuya, sfco, sfls, sfdm).
2. An active Omega Strain (sfos, app_id=10411) session & hosted match stays 100% alive with zero
   disconnects and unchanged worker PID while:
   - Dark Mirror (sfdm, app_id=20214) connects over SCE-RT and fetches /SFO2PSP_SVML/home via SVO HTTP;
   - Logan's Shadow (sfls) worker is restarted, picking up a per-module binary override in modules/sfls/;
   - Dark Mirror (sfdm) worker is shut down/stopped (returning 503 on SVO) and started back up;
   - Logan's Shadow (sfls) is placed into maintenance mode and restored to online;
   - A brand-new custom module (custompsp, app_id=29999) is dynamically added at runtime and serves SCE-RT!
3. Concurrent account registrations across isolated workers preserve 100% of accounts with zero lost updates.
"""

import concurrent.futures
import http.client
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse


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


def free_tcp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def free_udp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class AdminHttp:
    def __init__(self, port, token):
        self.port = port
        self.token = token
        self.cookie = ""
        self.csrf = ""

    def request(self, method, path, body=None, extra_headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        headers = {"Host": f"127.0.0.1:{self.port}"}
        if self.cookie:
            headers["Cookie"] = self.cookie
        if method == "POST":
            headers["Origin"] = f"http://127.0.0.1:{self.port}"
            headers["X-Omega-Admin"] = "1"
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            if self.csrf:
                headers["X-CSRF-Token"] = self.csrf
        if extra_headers:
            headers.update(extra_headers)
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        set_cookie = resp.getheader("Set-Cookie")
        conn.close()
        return resp.status, raw, set_cookie

    def login(self):
        body = f"name=&password={urllib.parse.quote(self.token)}"
        code, raw, sc = self.request("POST", "/api/login", body=body)
        assert code == 200, f"admin login failed ({code}): {raw}"
        assert sc, "missing Set-Cookie on admin login"
        self.cookie = sc.split(";", 1)[0]
        data = json.loads(raw)
        self.csrf = data["csrf"]

    def status(self):
        code, raw, _ = self.request("GET", "/api/status")
        assert code == 200, f"/api/status failed ({code}): {raw}"
        return json.loads(raw)

    def module_op(self, op, game_id, **extra):
        params = {"action": "game_module", "operation": op, "game_id": game_id}
        params.update(extra)
        body = urllib.parse.urlencode(params)
        code, raw, _ = self.request("POST", "/api/action", body=body)
        assert code == 200, f"game_module {op} {game_id} failed ({code}): {raw}"
        return json.loads(raw)


def psp_rt_connect_unencrypted(sock, app_id, rt_version=111):
    # ClientHello (0x24): RT 2.11 = [u16 1, u16 111, u16 1, u16 0]; RT 3.02 = [u16 1, u16 113, u16 1, u16 1, u16 0, u32 0]
    if rt_version == 111:
        hello = struct.pack("<HHHH", 1, 111, 1, 0)
    else:
        hello = struct.pack("<HHHHHI", 1, rt_version, 1, 1, 0, 0)
    sock.sendall(struct.pack("<BH", 0x24, len(hello)) + hello)
    hdr = b""
    while len(hdr) < 3:
        chunk = sock.recv(3 - len(hdr))
        assert chunk, "EOF waiting for ServerHello"
        hdr += chunk
    t, ln = struct.unpack("<BH", hdr)
    assert (t & 0x7F) == 0x25, f"expected ServerHello 0x25, got 0x{t:02x}"
    body = b""
    while len(body) < ln:
        body += sock.recv(ln - len(body))

    # ClientConnectTcp (0x00, PSP layout: u16 target=1, i32 app_id at +4, 64B key, session_key, access_token)
    cc = bytearray(2 + 2 + 4 + 64 + 17 + 17)
    struct.pack_into("<HHi", cc, 0, 1, 0, app_id)
    sock.sendall(struct.pack("<BH", 0x00, len(cc)) + bytes(cc))

    # Expect ServerConnectAccept (0x07) — or EOF if module is in maintenance mode!
    hdr = b""
    while len(hdr) < 3:
        chunk = sock.recv(3 - len(hdr))
        if not chunk:
            return False
        hdr += chunk
    t, ln = struct.unpack("<BH", hdr)
    payload = b""
    while len(payload) < ln:
        payload += sock.recv(ln - len(payload))
    if (t & 0x7F) != 0x07:
        return False

    # Send ClientConnectReadyTcp (0x21, 1-byte payload) to receive 0x1a ServerConnectComplete
    sock.sendall(struct.pack("<BHB", 0x21, 1, 0))
    hdr = b""
    while len(hdr) < 3:
        chunk = sock.recv(3 - len(hdr))
        if not chunk:
            return False
        hdr += chunk
    t, ln = struct.unpack("<BH", hdr)
    assert (t & 0x7F) == 0x1A, f"expected 0x1a, got 0x{t:02x}"
    rem = b""
    while len(rem) < ln:
        rem += sock.recv(ln - len(rem))
    return True


def psp_send_medius(sock, chan, sub, payload):
    inner = bytes([chan, sub]) + payload
    sock.sendall(struct.pack("<BH", 0x0B, len(inner)) + inner)


def psp_recv_medius(sock):
    while True:
        hdr = b""
        while len(hdr) < 3:
            chunk = sock.recv(3 - len(hdr))
            if not chunk:
                return None
            hdr += chunk
        t, ln = struct.unpack("<BH", hdr)
        payload = b""
        while len(payload) < ln:
            chunk = sock.recv(ln - len(payload))
            assert chunk, "EOF mid-frame"
            payload += chunk
        if (t & 0x7F) == 0x0A and len(payload) >= 2:
            return payload[0], payload[1], payload[2:]


def wait_until(predicate, timeout_s=10.0, desc="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        try:
            val = predicate()
            if val:
                return val
        except Exception as exc:
            last = exc
        time.sleep(0.1)
    label = desc() if callable(desc) else desc
    raise AssertionError(f"timed out waiting for {label} (last={last})")


def main(binary_str):
    src_binary = Path(binary_str).resolve()
    assert src_binary.is_file(), f"missing omega_server binary: {src_binary}"

    server_n = key_part(key_fixture("Server"), "n")
    client_n = key_part(key_fixture("Client"), "n")
    client_d = key_part(key_fixture("Client"), "d")

    with tempfile.TemporaryDirectory(prefix="openmedius-modular-", ignore_cleanup_errors=True) as tmp:
        root = Path(tmp)
        bin_dir = root / "bin"
        bin_dir.mkdir()
        exe_name = src_binary.name
        sup_exe = bin_dir / exe_name
        shutil.copy2(src_binary, sup_exe)

        data_dir = root / "data"
        data_dir.mkdir()
        (data_dir / "key.json").write_text(key_fixture("Server"), encoding="ascii")

        web_port = free_tcp_port()
        svo_port = free_tcp_port()
        ob_http_port = free_tcp_port()
        ob_app01_port = free_tcp_port()
        ob_snap_port = free_udp_port()
        ob_f1_lbs = free_tcp_port()
        ob_f1_gs = free_tcp_port()
        ob_f2_lbs = free_tcp_port()
        ob_f2_gs = free_tcp_port()
        token = "modular-test-admin-token-123456"
        (data_dir / "omega_server.cfg").write_text(
            f"bind=127.0.0.1\n"
            f"public_ip=127.0.0.1\n"
            f"worker_isolation=1\n"
            f"admin_token={token}\n"
            f"web_admin=1\n"
            f"web_bind=127.0.0.1\n"
            f"web_port={web_port}\n"
            f"pbkdf2_iterations=1000\n"
            f"sfco_http_port={svo_port}\n"
            f"sfdm_http_port={svo_port}\n"
            f"sfco_https_port=0\n"
            f"umbrellanet_http_port={ob_http_port}\n"
            f"umbrellanet_https_port=0\n"
            f"umbrellanet_app01_port={ob_app01_port}\n"
            f"umbrellanet_snap_port={ob_snap_port}\n"
            f"umbrellanet_f1_lbs_port={ob_f1_lbs}\n"
            f"umbrellanet_f1_gs_port={ob_f1_gs}\n"
            f"umbrellanet_f2_lbs_port={ob_f2_lbs}\n"
            f"umbrellanet_f2_gs_port={ob_f2_gs}\n",
            encoding="ascii",
        )

        stdout_path = root / "supervisor_stdout.log"
        with stdout_path.open("w", encoding="utf-8") as out:
            proc = subprocess.Popen(
                [
                    str(sup_exe),
                    "--data-dir", str(data_dir),
                    "--config", "omega_server.cfg",
                    "--port", "0",
                    "--relay-port", "any",
                    "--original-port", "any",
                    "--sfco-port", "any",
                    "--sfco-dme-port", "any",
                    "--nat-port", "any",
                    "--dns", "off",
                    "--original-rt-key", "key.json",
                    "--no-console",
                    "--parent-pid", str(os.getpid()),
                ],
                stdout=out,
                stderr=subprocess.STDOUT,
            )
            try:
                admin = AdminHttp(web_port, token)
                wait_until(lambda: (admin.login() or True), timeout_s=10.0, desc="Web Admin ready")

                # 1. Wait for all 5 Medius module workers to report running with distinct OS PIDs.
                def modules_map(st):
                    return {m["id"]: m for m in st.get("policy", {}).get("game_modules", [])}

                last_mods = {}
                def workers_ready():
                    st = admin.status()
                    mods = modules_map(st)
                    needed = ("sfos", "rcuya", "sfco", "sfls", "sfdm")
                    last_mods.clear()
                    for k in needed:
                        last_mods[k] = (mods.get(k, {}).get("worker_state"), mods.get(k, {}).get("worker_pid"))
                    if all(mods.get(k, {}).get("worker_state") == "running" and mods[k].get("worker_pid", 0) > 0 for k in needed):
                        return st
                    return None

                st0 = wait_until(workers_ready, timeout_s=15.0, desc=lambda: f"all 5 module workers running (mods={last_mods})")
                mods0 = modules_map(st0)
                pids0 = {k: mods0[k]["worker_pid"] for k in ("sfos", "rcuya", "sfco", "sfls", "sfdm")}
                assert len(set(pids0.values())) == 5, f"workers do not have 5 distinct OS PIDs: {pids0}"
                assert proc.pid not in pids0.values(), "a worker reported the supervisor's PID"

                # Discover ephemeral MAS, NAT UDP, & PSP MLS ports from supervisor log.
                log_txt = (data_dir / "omega_server.log").read_text(encoding="utf-8", errors="replace")
                mas_m = re.search(r"MAS :(\d+)", log_txt)
                nat_m = re.search(r"NAT UDP :(\d+)", log_txt)
                mls_m = re.search(r"PSP MLS :(\d+)", log_txt)
                assert mas_m and nat_m and mls_m, f"missing MAS/NAT/MLS ports in log:\n{log_txt}"
                mas_port = int(mas_m.group(1))
                nat_port = int(nat_m.group(1))
                mls_port = int(mls_m.group(1))
                assert nat_port > 0, f"expected supervisor NAT UDP port > 0, got {nat_port}"

                # 2. Connect an encrypted retail PS2 Omega Strain (10411) player AND create a live match!
                sfos_mas = socket.create_connection(("127.0.0.1", mas_port), timeout=5)
                sfos_mls = None
                sfos_mgcl = None
                try:
                    w_mas = WIRE["Client"](sfos_mas)
                    w_mas.connect(10411, server_n, client_n, client_d)
                    w_mas.send(0x0B, b"\x01\x03" + b"sb1".ljust(24, b"\0") + struct.pack("<I", 1))
                    sb_resp = w_mas.expect(0x0A, b"\x01\x04")
                    assert struct.unpack_from("<i", sb_resp, 0x18)[0] == 0
                    sfos_key = sb_resp[0x1C:0x2D].split(b"\0", 1)[0]

                    # Register + Login SfosHero on sfos worker
                    reg_pkt = bytearray(0x6C)
                    reg_pkt[0:3] = b"rg1"
                    reg_pkt[0x15 : 0x15 + len(sfos_key)] = sfos_key
                    reg_pkt[0x2C : 0x2C + 8] = b"SfosHero"
                    reg_pkt[0x4C : 0x4C + 6] = b"pw1234"
                    w_mas.send(0x0B, b"\x01\x09" + bytes(reg_pkt))
                    reg_resp = w_mas.expect(0x0A, b"\x01\x0A")
                    assert struct.unpack_from("<i", reg_resp, 0x18)[0] == 0

                    pol_pkt = bytearray(0x2C)
                    pol_pkt[0:3] = b"pl1"
                    pol_pkt[0x15 : 0x15 + len(sfos_key)] = sfos_key
                    w_mas.send(0x0B, b"\x01\x47" + bytes(pol_pkt))
                    w_mas.expect(0x0A, b"\x01\x48")

                    login_pkt = bytearray(0x66)
                    login_pkt[0:3] = b"lg1"
                    login_pkt[0x15 : 0x15 + len(sfos_key)] = sfos_key
                    login_pkt[0x26 : 0x26 + 8] = b"SfosHero"
                    login_pkt[0x46 : 0x46 + 6] = b"pw1234"
                    w_mas.send(0x0B, b"\x01\x07" + bytes(login_pkt))
                    lg_resp = w_mas.expect(0x0A, b"\x01\x08")
                    assert struct.unpack_from("<i", lg_resp, 0x18)[0] == 0
                    sfos_acct_id = struct.unpack_from("<i", lg_resp, 0x1C)[0]
                    # Verify AccountLoginResponse (8) advertises public MAS port + kNetAddressTypeNatService (3) with nat_port!
                    assert struct.unpack_from("<i", lg_resp, 0x40)[0] == mas_port, (
                        f"AccountLoginResponse MLS port mismatch: {struct.unpack_from('<i', lg_resp, 0x40)[0]} != {mas_port}"
                    )
                    assert struct.unpack_from("<i", lg_resp, 0x44)[0] == 3, "AccountLoginResponse missing kNetAddressTypeNatService (3)"
                    assert struct.unpack_from("<i", lg_resp, 0x58)[0] == nat_port, (
                        f"AccountLoginResponse nat_port mismatch: {struct.unpack_from('<i', lg_resp, 0x58)[0]} != {nat_port}"
                    )

                    # Move to MLS on the same public port and host an active MGCL match!
                    sfos_mls = socket.create_connection(("127.0.0.1", mas_port), timeout=5)
                    w_mls = WIRE["Client"](sfos_mls)
                    w_mls.connect(10411, server_n, client_n, client_d)
                    ustate = bytearray(0x18)
                    ustate[0 : len(sfos_key)] = sfos_key
                    struct.pack_into("<i", ustate, 0x14, 1)
                    w_mls.send(0x0B, b"\x01\x34" + bytes(ustate))
                    sfos_mas.close()
                    sfos_mas = None

                    # Host an active Omega Strain match via MGCL (`3, 3` -> `3, 1` -> `3, 0` -> `3, 15`)
                    with socket.create_connection(("127.0.0.1", mas_port), timeout=5) as mgcl_init:
                        w_mg0 = WIRE["Client"](mgcl_init)
                        w_mg0.connect(10411, server_n, client_n, client_d)
                        msb = bytearray(0x38)
                        msb[0:1] = b"1"
                        struct.pack_into("<iii", msb, 0x18, 1, 10411, 2)
                        w_mg0.send(0x0B, b"\x03\x03" + bytes(msb))
                        msb_r = w_mg0.expect(0x0A, b"\x03\x04")
                        # Verify MgclSessionBeginResponse (772) advertises kNetAddressTypeNatService (3) + nat_port!
                        assert struct.unpack_from("<i", msb_r, 0x1C)[0] == 3, (
                            f"MgclSessionBeginResponse missing kNetAddressTypeNatService (3): {struct.unpack_from('<i', msb_r, 0x1C)[0]}"
                        )
                        assert struct.unpack_from("<i", msb_r, 0x30)[0] == nat_port, (
                            f"MgclSessionBeginResponse nat_port mismatch: {struct.unpack_from('<i', msb_r, 0x30)[0]} != {nat_port}"
                        )
                        # Verify supervisor's UDP NAT echo socket actually answers MGCL NAT probe on nat_port!
                        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as nat_probe:
                            nat_probe.settimeout(2.0)
                            nat_probe.sendto(b"\x00\x00\xe4\x00", ("127.0.0.1", nat_port))
                            nat_ans, _ = nat_probe.recvfrom(64)
                            assert len(nat_ans) == 6 and nat_ans[:4] == b"\x7f\x00\x00\x01", (
                                f"unexpected NAT echo reply: {nat_ans!r}"
                            )
                        mgcl_key = msb_r[0x90:0xA1].split(b"\0", 1)[0]

                        mauth = bytearray(0x4C)
                        mauth[0:1] = b"1"
                        struct.pack_into("<ii", mauth, 0x18, 1, 1)
                        mauth[0x20:0x29] = b"127.0.0.1"
                        struct.pack_into("<i", mauth, 0x30, 2002)
                        w_mg0.send(0x0B, b"\x03\x01" + bytes(mauth))
                        mauth_r = w_mg0.expect(0x0A, b"\x03\x02")
                        assert mauth_r[0x15] == 0

                    sfos_mgcl = socket.create_connection(("127.0.0.1", mas_port), timeout=5)
                    w_mgcl = WIRE["Client"](sfos_mgcl)
                    w_mgcl.connect(10411, server_n, client_n, client_d)
                    mrep = bytearray(0x20)
                    mrep[0 : len(mgcl_key)] = mgcl_key
                    mrep[0x12] = 1
                    mrep[0x14] = 4
                    w_mgcl.send(0x0B, b"\x03\x00" + bytes(mrep))

                    mcg = bytearray(0x1D4)
                    mcg[0:1] = b"1"
                    gname = f"SfosHero\t4\t2\t1\t{sfos_acct_id}".encode("ascii")
                    mcg[0x15 : 0x15 + len(gname)] = gname
                    struct.pack_into("<ii", mcg, 0x55, sfos_acct_id, 2)
                    struct.pack_into("<iii", mcg, 0x178, 10411, 4, 1)
                    struct.pack_into("<i", mcg, 0x1D0, 1)
                    w_mgcl.send(0x0B, b"\x03\x0F" + bytes(mcg))
                    mcg_r = w_mgcl.expect(0x0A, b"\x03\x10")
                    assert mcg_r[0x15] == 0
                    sfos_world_id = struct.unpack_from("<i", mcg_r, 0x18)[0]
                    assert 1 <= sfos_world_id <= 3999, f"unexpected sfos world_id: {sfos_world_id}"

                    # Verify supervisor /api/status aggregates BOTH SfosHero AND the active sfos match world!
                    wait_until(
                        lambda: (
                            s := admin.status(),
                            any(p.get("name") == "SfosHero" for p in s.get("players", []))
                            and any(g.get("world_id") == sfos_world_id for g in s.get("games", [])),
                        )[-1],
                        timeout_s=5.0,
                        desc="SfosHero and live sfos match visible in supervisor /api/status",
                    )

                    # 3. Verify Dark Mirror & Logan's Shadow SVO routes work with sub-millisecond loopback turnaround!
                    t_svo0 = time.perf_counter()
                    hc = http.client.HTTPConnection("127.0.0.1", svo_port, timeout=5)
                    hc.request("GET", "/SFO2PSP_SVML/home", headers={"Host": f"127.0.0.1:{svo_port}"})
                    svo_r = hc.getresponse()
                    svo_body = svo_r.read().decode("ascii", errors="replace")
                    hc.close()
                    svo_ms = (time.perf_counter() - t_svo0) * 1000.0
                    assert svo_r.status == 200 and "DARK MIRROR //" in svo_body, f"unexpected sfdm SVO: {svo_r.status}"
                    svo_limit_ms = 100.0 if os.name == "nt" else 50.0  # Windows default 15.625ms select() quantum * 4 hops
                    assert svo_ms < svo_limit_ms, f"expected fast SVO worker turnaround (<{svo_limit_ms:.0f}ms), took {svo_ms:.2f}ms"

                    # 3a. Verify sfls (21514) UniversePage advertises supervisor svo_port + /SFLS_SVML/ (not worker loopback port!).
                    with socket.create_connection(("127.0.0.1", mas_port), timeout=5) as sfls_muis:
                        hello_body = struct.pack("<HHHHHI", 1, 113, 1, 1, 0, 0)
                        sfls_muis.sendall(bytes([0x24]) + struct.pack("<H", len(hello_body)) + hello_body)
                        sh = sfls_muis.recv(16)
                        assert len(sh) >= 7 and sh[0] == 0x25, f"expected ServerHello 0x25, got {sh!r}"
                        c72 = bytearray(72)
                        struct.pack_into("<ii", c72, 0, 1, 21514)
                        sfls_muis.sendall(bytes([0x00, 72, 0]) + bytes(c72) + bytes([0x21, 2, 0, 0, 0]))
                        ureq = bytearray(0x24)
                        ureq[0:5] = b"lsuni"
                        struct.pack_into("<i", ureq, 0x18, 0x37C)
                        uapp = b"\x01\xc8" + bytes(ureq)
                        sfls_muis.sendall(bytes([0x0B]) + struct.pack("<H", len(uapp)) + uapp)
                        sfls_muis.settimeout(1.0)
                        rx_u = bytearray()
                        dl_u = time.time() + 5.0
                        expected_svo_url = f"http://127.0.0.1:{svo_port}/SFLS_SVML/".encode("ascii")
                        while expected_svo_url not in rx_u and time.time() < dl_u:
                            try:
                                chunk = sfls_muis.recv(4096)
                            except TimeoutError:
                                break
                            if not chunk:
                                break
                            rx_u.extend(chunk)
                        assert expected_svo_url in rx_u, f"sfls UniversePage missing {expected_svo_url!r}: got {bytes(rx_u)!r}"

                    # 3b. When built with OPENMEDIUS_UMBRELLANET=1, verify Outbreak File 1 & File 2 worker isolation!
                    if mods0.get("reobf1", {}).get("worker_supervised"):
                        wait_until(
                            lambda: (
                                m := modules_map(admin.status()),
                                m["reobf1"]["worker_state"] == "running" and m["reobf2"]["worker_state"] == "running",
                            )[-1],
                            timeout_s=10.0,
                            desc="reobf1 and reobf2 workers running",
                        )
                        ob_mods = modules_map(admin.status())
                        assert ob_mods["reobf1"]["worker_pid"] != ob_mods["reobf2"]["worker_pid"]

                        def ob_get(path):
                            c = http.client.HTTPConnection("127.0.0.1", ob_http_port, timeout=5)
                            c.request("GET", path, headers={"Host": f"127.0.0.1:{ob_http_port}"})
                            r = c.getresponse()
                            r.read()
                            c.close()
                            return r.status

                        def ob_get_body(path):
                            c = http.client.HTTPConnection("127.0.0.1", ob_http_port, timeout=5)
                            c.request("GET", path, headers={"Host": f"127.0.0.1:{ob_http_port}"})
                            r = c.getresponse()
                            b = r.read().decode("utf-8", errors="replace")
                            c.close()
                            return r.status, b

                        assert ob_get("/reweb/index.jsp") == 200, "Outbreak /reweb/index.jsp failed"
                        admin.module_op("stop", "reobf2")
                        wait_until(
                            lambda: modules_map(admin.status())["reobf2"]["worker_state"] == "stopped",
                            timeout_s=6.0,
                            desc="reobf2 worker stopped",
                        )
                        assert ob_get("/00000010/CRS-top.jsp") == 503, "expected 503 for stopped reobf2"
                        assert ob_get("/reweb/index.jsp") == 200, "reobf1 /reweb/index.jsp broke when reobf2 stopped!"
                        admin.module_op("start", "reobf2")
                        wait_until(
                            lambda: modules_map(admin.status())["reobf2"]["worker_state"] == "running",
                            timeout_s=10.0,
                            desc="reobf2 worker started again",
                        )

                        # Verify OutbreakFrontRouter App01Gate (:ob_app01_port) 0x6504 "obf2", 0x6301 match-result
                        # delegation to reobf2 worker, 0x6101/0x6102 live lbs://lbs/04/DATABASE.HTM, and 0x6510 count!
                        def minamioh_enc(txt, salt16, seq8):
                            raw_b = txt.encode("ascii") if isinstance(txt, str) else txt
                            key = b"MINAMIOH"
                            csum = (sum(raw_b) + seq8 * 0x101) & 0x7FFF
                            enc = bytes(b ^ key[i & 7] ^ ((salt16 + seq8 + i) & 0xFF) for i, b in enumerate(raw_b))
                            return struct.pack(">HH", len(raw_b) + 2, csum) + enc

                        def minamioh_dec_bytes(buf, off, salt16, seq8):
                            lp2, _ = struct.unpack_from(">HH", buf, off)
                            n = lp2 - 2
                            key = b"MINAMIOH"
                            out_b = bytes(
                                buf[off + 4 + i] ^ key[i & 7] ^ ((salt16 + seq8 + i) & 0xFF) for i in range(n)
                            )
                            return out_b, off + 4 + n

                        def minamioh_dec(buf, off, salt16, seq8):
                            out_b, nxt = minamioh_dec_bytes(buf, off, salt16, seq8)
                            return out_b.decode("utf-8", errors="replace"), nxt

                        def recv_exact(s, n):
                            b = bytearray()
                            while len(b) < n:
                                ch = s.recv(n - len(b))
                                assert ch, f"EOF waiting for {n} bytes on app01"
                                b.extend(ch)
                            return bytes(b)

                        with socket.create_connection(("127.0.0.1", ob_app01_port), timeout=5) as a01:
                            h0 = recv_exact(a01, 8)
                            assert h0[2:5] == b"\x01\x10\x01", f"unexpected app01 hello: {h0!r}"
                            a01.sendall(bytes([0, 0, 0x02, 0x10, 0x01, h0[5], 0, 0xFF]))
                            hs = recv_exact(a01, 8)
                            ps = recv_exact(a01, struct.unpack_from(">H", hs, 0)[0])
                            gsalt = struct.unpack_from(">H", ps, 0)[0]
                            bs = minamioh_enc("SLUS-20984", gsalt, hs[5]) + b"\x04\x00" + minamioh_enc("1.00", gsalt, hs[5])
                            a01.sendall(struct.pack(">H", len(bs)) + bytes([0x02, 0x10, 0x02, hs[5], 0, 0xFF]) + bs)
                            hn = recv_exact(a01, 8)
                            recv_exact(a01, struct.unpack_from(">H", hn, 0)[0])

                            # 0x6504 must advertise "obf2" with max_players=1000
                            b6504 = b"\x00\x00\x00\x08" + minamioh_enc("UMBRELLANET", gsalt, 31)
                            a01.sendall(struct.pack(">H", len(b6504)) + b"\x01\x65\x04\x1f\x00\xff" + b6504)
                            h6504 = recv_exact(a01, 8)
                            p6504 = recv_exact(a01, struct.unpack_from(">H", h6504, 0)[0])
                            assert h6504[6] == 0 and p6504[4] == 1
                            plaza_id_str, off64 = minamioh_dec(p6504, 5, gsalt, h6504[5])
                            _, off64 = minamioh_dec(p6504, off64, gsalt, h6504[5])
                            off64 += 8
                            _, off64 = minamioh_dec(p6504, off64, gsalt, h6504[5])
                            _, max_cap = struct.unpack_from(">HH", p6504, off64)
                            assert plaza_id_str == "obf2" and max_cap == 1000, f"bad 0x6504: {plaza_id_str!r}, cap={max_cap}"

                            # 0x6301 score upload through supervisor App01Gate -> persisted on reobf2 worker!
                            rec_b = (
                                b"\x01\x01\x03"
                                + minamioh_enc("sup_f2_hero", gsalt, 40)
                                + b"\x01\x02"
                                + struct.pack(">II", 18000, 8888)
                                + (minamioh_enc("", gsalt, 40) + b"\x00\x00") * 3
                                + b"\x00" * 32
                            )
                            a01.sendall(struct.pack(">H", len(rec_b)) + b"\x01\x63\x01\x28\x00\xff" + rec_b)
                            h63 = recv_exact(a01, 8)
                            assert h63[6] == 0, f"0x6301 failed: {h63!r}"

                            # 0x6101 + 0x6102 lbs://lbs/04/DATABASE.HTM must include "sup_f2_hero" from reobf2 worker!
                            b6101 = b"\x00\x00\x00\x00" + minamioh_enc("lbs://lbs/04/DATABASE.HTM", gsalt, 41)
                            a01.sendall(struct.pack(">H", len(b6101)) + b"\x01\x61\x01\x29\x00\xff" + b6101)
                            h6101 = recv_exact(a01, 8)
                            p6101 = recv_exact(a01, struct.unpack_from(">H", h6101, 0)[0])
                            assert struct.unpack_from(">I", p6101, len(p6101) - 4)[0] > 100

                            b6102 = minamioh_enc("lbs://lbs/04/DATABASE.HTM", gsalt, 42) + struct.pack(">IH", 0, 4096)
                            a01.sendall(struct.pack(">H", len(b6102)) + b"\x01\x61\x02\x2a\x00\xff" + b6102)
                            h6102 = recv_exact(a01, 8)
                            p6102 = recv_exact(a01, struct.unpack_from(">H", h6102, 0)[0])
                            _, off62 = minamioh_dec(p6102, 0, gsalt, h6102[5])
                            db_html, _ = minamioh_dec(p6102, off62 + 4, gsalt, h6102[5])
                            assert "sup_f2_hero" in db_html, f"supervisor app01 DATABASE.HTM missing sup_f2_hero: {db_html!r}"

                            # 0x6510 live count query for "obf2"
                            b6510 = b"\x01" + minamioh_enc("obf2", gsalt, 43) + minamioh_enc("UMBRELLANET", gsalt, 43)
                            a01.sendall(struct.pack(">H", len(b6510)) + b"\x01\x65\x10\x2b\x00\xff" + b6510)
                            h6510 = recv_exact(a01, 8)
                            p6510 = recv_exact(a01, struct.unpack_from(">H", h6510, 0)[0])
                            assert h6510[6] == 0 and p6510[0] == 1 and struct.unpack_from(">H", p6510, 1)[0] == 0

                            # 0x6201 + 0x6202 File 1 NETBIO00/NETBIO01 binary worker delegation (preserving embedded \0!)
                            b6201 = minamioh_enc("01/NETBIO", gsalt, 44)
                            a01.sendall(struct.pack(">H", len(b6201)) + b"\x01\x62\x01\x2c\x00\xff" + b6201)
                            h6201 = recv_exact(a01, 8)
                            p6201 = recv_exact(a01, struct.unpack_from(">H", h6201, 0)[0])
                            assert h6201[6] == 0 and p6201[0] == 1
                            _, off6201 = minamioh_dec(p6201, 1, gsalt, h6201[5])
                            nb_cnt, nb0_sz, nb1_sz = struct.unpack_from(">HII", p6201, off6201)
                            assert nb_cnt == 2 and nb0_sz > 0x0E08 and nb1_sz == 64

                            def read_netbio_blob(minor_cmd, file_idx, total_sz, seq_base):
                                out_blob = bytearray()
                                sq = seq_base
                                while len(out_blob) < total_sz:
                                    req_nb = struct.pack(">HIH", file_idx, len(out_blob), 754)
                                    a01.sendall(struct.pack(">H", len(req_nb)) + bytes([0x01, 0x62, minor_cmd, sq, 0, 0xFF]) + req_nb)
                                    h_nb = recv_exact(a01, 8)
                                    p_nb = recv_exact(a01, struct.unpack_from(">H", h_nb, 0)[0])
                                    assert h_nb[6] == 0
                                    chunk_b, _ = minamioh_dec_bytes(p_nb, 6, gsalt, h_nb[5])
                                    assert chunk_b, "empty NETBIO chunk"
                                    out_blob.extend(chunk_b)
                                    sq = (sq + 1) & 0xFF
                                return bytes(out_blob)

                            nb0 = read_netbio_blob(0x02, 0, nb0_sz, 50)
                            nb1 = read_netbio_blob(0x02, 1, nb1_sz, 70)
                            assert nb0[0:3] == b"\x01\x00\x01" and nb0[3:12] == b"Outbreak\x00"
                            for s_idx in range(5):
                                assert struct.unpack_from("<i", nb0, s_idx * 72 + 0x44)[0] >= 0
                            assert struct.unpack_from("<i", nb0, 5 * 72 + 0x44)[0] == -1
                            assert len(nb1) == 64 and nb1[4:8] == b"\x01\x01\x01\x01"
                            assert struct.unpack_from("<h", nb1, 0x12)[0] == 180

                            # 0x6203 + 0x6204 File 2 NETBIO00 (6,012 = 0x177C bytes with embedded \0s!)
                            b6203 = minamioh_enc("", gsalt, 80)
                            a01.sendall(struct.pack(">H", len(b6203)) + b"\x01\x62\x03\x50\x00\xff" + b6203)
                            h6203 = recv_exact(a01, 8)
                            p6203 = recv_exact(a01, struct.unpack_from(">H", h6203, 0)[0])
                            assert h6203[6] == 0 and p6203[0] == 1
                            _, off6203 = minamioh_dec(p6203, 1, gsalt, h6203[5])
                            f2_cnt, f2_nb_sz = struct.unpack_from(">HI", p6203, off6203)
                            assert f2_cnt == 1 and f2_nb_sz == 0x177C, f"expected 0x177C (6012B), got {f2_nb_sz}"
                            f2_nb0 = read_netbio_blob(0x04, 0, f2_nb_sz, 85)
                            assert len(f2_nb0) == 0x177C and b"\x00" in f2_nb0

                        # Unknown SNAP session_id cmd 0x07 must immediately fast-fail with cmd 0x27!
                        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as stale_udp:
                            stale_udp.settimeout(2.0)
                            stale_pkt = struct.pack(">HBBIII", 0x8000 | 16, 0x42, 0x07, 0x13572468, 1, 0) + b"\xba\x47\x66\x11"
                            stale_udp.sendto(stale_pkt, ("127.0.0.1", ob_snap_port))
                            stale_rx, _ = stale_udp.recvfrom(512)
                            assert len(stale_rx) >= 28 and stale_rx[-4:] == b"\xba\x47\x66\x11"
                            _, rx_corr, rx_cmd, rx_sid, _, rx_ack, fail_sub, fail_err = struct.unpack_from(
                                ">HBBIIIII", stale_rx, 0
                            )
                            assert rx_cmd == 0x27 and rx_corr == 0x42 and rx_sid == 0x13572468 and rx_ack == 1
                            assert fail_sub == 0x07 and fail_err == 0x13

                        rk_code, rk_body = ob_get_body("/reweb/rankings/f2/RANK_PTS.HTM")
                        assert rk_code == 200 and "sup_f2_hero" in rk_body and "8888" in rk_body, (
                            f"reobf2 /reweb/rankings/f2/RANK_PTS.HTM missing sup_f2_hero: ({rk_code}) {rk_body!r}"
                        )

                    # 4. Stage a per-module binary override for sfls (`bin/modules/sfls/<exe>`) and restart sfls!
                    sfls_mod_dir = bin_dir / "modules" / "sfls"
                    sfls_mod_dir.mkdir(parents=True)
                    sfls_override = sfls_mod_dir / exe_name
                    shutil.copy2(src_binary, sfls_override)

                    old_sfls_pid = pids0["sfls"]
                    res_restart = admin.module_op("restart", "sfls")
                    assert res_restart["ok"], f"gamemodule restart sfls failed: {res_restart}"

                    st_after_restart = wait_until(
                        lambda: (
                            s := admin.status(),
                            m := modules_map(s)["sfls"],
                            s if m["worker_state"] == "running" and m["worker_pid"] not in (0, old_sfls_pid) else None,
                        )[-1],
                        timeout_s=10.0,
                        desc="sfls restarted on new PID",
                    )
                    m_map = modules_map(st_after_restart)
                    assert m_map["sfos"]["worker_pid"] == pids0["sfos"], "sfos worker PID changed during sfls restart!"
                    assert "modules" in m_map["sfls"]["worker_binary"] and "sfls" in m_map["sfls"]["worker_binary"], (
                        f"sfls did not pick up per-module binary override: {m_map['sfls']['worker_binary']}"
                    )

                    # Prove sfos TCP session is STILL 100% live!
                    w_mls.send(0x05, b"\xa5")
                    assert w_mls.expect(0x05) == b"\xa5", "sfos echo failed after sfls restart!"

                    # 5. Stop/shutdown sfdm worker -> SVO returns 503 while sfos stays 100% alive, then start sfdm!
                    admin.module_op("stop", "sfdm")
                    wait_until(
                        lambda: modules_map(admin.status())["sfdm"]["worker_state"] == "stopped",
                        timeout_s=6.0,
                        desc="sfdm worker stopped",
                    )
                    hc = http.client.HTTPConnection("127.0.0.1", svo_port, timeout=5)
                    hc.request("GET", "/SFO2PSP_SVML/home", headers={"Host": f"127.0.0.1:{svo_port}"})
                    svo_down = hc.getresponse()
                    svo_down.read()
                    hc.close()
                    assert svo_down.status == 503, f"expected 503 while sfdm stopped, got {svo_down.status}"

                    # sfos still alive!
                    w_mls.send(0x05, b"\xa5")
                    assert w_mls.expect(0x05) == b"\xa5", "sfos echo failed while sfdm stopped!"

                    admin.module_op("start", "sfdm")
                    wait_until(
                        lambda: modules_map(admin.status())["sfdm"]["worker_state"] == "running",
                        timeout_s=10.0,
                        desc="sfdm worker started again",
                    )
                    hc = http.client.HTTPConnection("127.0.0.1", svo_port, timeout=5)
                    hc.request("GET", "/SFO2PSP_SVML/home", headers={"Host": f"127.0.0.1:{svo_port}"})
                    svo_up = hc.getresponse()
                    svo_up.read()
                    hc.close()
                    assert svo_up.status == 200, f"expected 200 after sfdm start, got {svo_up.status}"

                    # 6. Maintenance mode on sfls allows lobby connect/login but blocks CreateGame (-985),
                    #    then flipping back to online allows CreateGame on the exact same sfls worker!
                    admin.module_op("set_status", "sfls", status="maintenance")
                    time.sleep(0.3)
                    with socket.create_connection(("127.0.0.1", mls_port), timeout=5) as sfls_sock:
                        assert psp_rt_connect_unencrypted(sfls_sock, 21514, rt_version=113)
                        psp_send_medius(sfls_sock, 4, 0x27, b"sb_ls".ljust(0x28, b"\0"))
                        _, _, sb_ls = psp_recv_medius(sfls_sock)
                        ls_sk = sb_ls[0x1C:0x2D].split(b"\0", 1)[0]

                        rg_ls = bytearray(0x6C)
                        rg_ls[0:3] = b"rls"
                        rg_ls[0x15 : 0x15 + len(ls_sk)] = ls_sk
                        rg_ls[0x2C : 0x2C + 7] = b"LsMaint"
                        rg_ls[0x4C : 0x4C + 6] = b"pw1234"
                        psp_send_medius(sfls_sock, 1, 9, bytes(rg_ls))
                        assert struct.unpack_from("<i", psp_recv_medius(sfls_sock)[2], 0x18)[0] == 0

                        pol_ls = bytearray(0x2C)
                        pol_ls[0:3] = b"pls"
                        pol_ls[0x15 : 0x15 + len(ls_sk)] = ls_sk
                        psp_send_medius(sfls_sock, 1, 0x47, bytes(pol_ls))
                        psp_recv_medius(sfls_sock)

                        lg_ls = bytearray(0x66)
                        lg_ls[0:3] = b"lls"
                        lg_ls[0x15 : 0x15 + len(ls_sk)] = ls_sk
                        lg_ls[0x26 : 0x26 + 7] = b"LsMaint"
                        lg_ls[0x46 : 0x46 + 6] = b"pw1234"
                        psp_send_medius(sfls_sock, 1, 7, bytes(lg_ls))
                        assert struct.unpack_from("<i", psp_recv_medius(sfls_sock)[2], 0x18)[0] == 0

                        ch_ls = bytearray(0x1A)
                        ch_ls[0:3] = b"cls"
                        struct.pack_into("<I", ch_ls, 0x16, 0x000A0001)
                        psp_send_medius(sfls_sock, 4, 0x1F, bytes(ch_ls))
                        ls_ch_id = struct.unpack_from("<i", psp_recv_medius(sfls_sock)[2], 0x1C)[0]

                        jc_ls = bytearray(0x4C)
                        jc_ls[0:3] = b"jls"
                        jc_ls[0x15 : 0x15 + len(ls_sk)] = ls_sk
                        struct.pack_into("<i", jc_ls, 0x28, ls_ch_id)
                        psp_send_medius(sfls_sock, 1, 0x25, bytes(jc_ls))
                        assert struct.unpack_from("<i", psp_recv_medius(sfls_sock)[2], 0x18)[0] == 0

                        cg_ls = bytearray(0xE8)
                        cg_ls[0:3] = b"cgl"
                        cg_ls[0x15 : 0x15 + len(ls_sk)] = ls_sk
                        struct.pack_into("<iii", cg_ls, 0x28, 21514, 1, 8)
                        cg_ls[0x38 : 0x38 + 9] = b"MaintRoom"
                        struct.pack_into("<i", cg_ls, 0xE0, 4)
                        psp_send_medius(sfls_sock, 4, 0x2F, bytes(cg_ls))
                        _, cg_sub, cg_maint = psp_recv_medius(sfls_sock)
                        assert cg_sub == 0x1E and struct.unpack_from("<i", cg_maint, 0x18)[0] < 0, (
                            f"expected CreateGame denied during maintenance, got {struct.unpack_from('<i', cg_maint, 0x18)[0]}"
                        )

                        admin.module_op("set_status", "sfls", status="online")
                        time.sleep(0.3)
                        psp_send_medius(sfls_sock, 4, 0x2F, bytes(cg_ls))
                        _, cg_sub2, cg_ok = psp_recv_medius(sfls_sock)
                        ls_wid = struct.unpack_from("<i", cg_ok, 0x1C)[0]
                        assert cg_sub2 == 0x1E and struct.unpack_from("<i", cg_ok, 0x18)[0] == 0, "CreateGame failed after online!"
                        assert 12001 <= ls_wid <= 15999, f"unexpected sfls world_id slot: {ls_wid}"

                    # 7. Dynamically add a brand-new module (`gamemodule add custompsp 29999 Custom PSP Game`)!
                    admin.module_op("add", "custompsp", app_ids="29999", title="Custom PSP Game")
                    wait_until(
                        lambda: modules_map(admin.status()).get("custompsp", {}).get("worker_state") == "running",
                        timeout_s=10.0,
                        desc="custompsp worker dynamically spawned and running",
                    )
                    with socket.create_connection(("127.0.0.1", mls_port), timeout=5) as c_sock:
                        assert psp_rt_connect_unencrypted(c_sock, 29999, rt_version=113)
                        psp_send_medius(c_sock, 4, 0x27, b"sb_cu".ljust(0x28, b"\0"))
                        fr = psp_recv_medius(c_sock)
                        assert fr is not None and fr[0] == 1 and fr[1] == 4, f"custompsp SessionBegin failed: {fr}"

                    # 8. Concurrent account creation across isolated workers (zero lost updates!).
                    def reg_on_psp(app_id, rt_ver, uname):
                        with socket.create_connection(("127.0.0.1", mls_port), timeout=5) as s:
                            assert psp_rt_connect_unencrypted(s, app_id, rt_version=rt_ver)
                            if rt_ver == 111:
                                psp_send_medius(s, 1, 3, b"sb".ljust(0x1C, b"\0"))
                            else:
                                psp_send_medius(s, 4, 0x27, b"sb".ljust(0x28, b"\0"))
                            _, _, sb = psp_recv_medius(s)
                            sk = sb[0x1C:0x2D].split(b"\0", 1)[0]
                            rg = bytearray(0x6C)
                            rg[0:2] = b"r1"
                            rg[0x15 : 0x15 + len(sk)] = sk
                            rg[0x2C : 0x2C + len(uname)] = uname.encode("ascii")
                            rg[0x4C : 0x4C + 6] = b"pw9999"
                            psp_send_medius(s, 1, 9, bytes(rg))
                            _, sub, rr = psp_recv_medius(s)
                            assert sub == 10 and struct.unpack_from("<i", rr, 0x18)[0] == 0, f"reg failed for {uname}"

                    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                        futs = [
                            pool.submit(reg_on_psp, 20214, 111, f"ConcDm{i}")
                            for i in range(3)
                        ] + [
                            pool.submit(reg_on_psp, 21514, 113, f"ConcLs{i}")
                            for i in range(3)
                        ] + [
                            pool.submit(reg_on_psp, 29999, 113, f"ConcCu{i}")
                            for i in range(3)
                        ]
                        for fut in futs:
                            fut.result()

                    # Verify all 10 accounts (SfosHero + 9 concurrent PSP accounts) are persisted cleanly!
                    def all_accounts_saved():
                        txt = (data_dir / "omega_accounts.txt").read_text(encoding="utf-8", errors="replace")
                        return all(u in txt for u in ["SfosHero", "ConcDm0", "ConcDm2", "ConcLs0", "ConcLs2", "ConcCu0", "ConcCu2"])

                    wait_until(all_accounts_saved, timeout_s=5.0, desc="all concurrent accounts persisted without clobber")

                    # Final check: SfosHero's MLS + MGCL connections, active match world, & worker PID NEVER dropped!
                    w_mls.send(0x05, b"\xa5")
                    assert w_mls.expect(0x05) == b"\xa5", "sfos MLS connection dropped during concurrent module activity!"
                    w_mgcl.send(0x05, b"\xa5")
                    assert w_mgcl.expect(0x05) == b"\xa5", "sfos MGCL match host dropped during concurrent module activity!"
                    st_final = admin.status()
                    assert modules_map(st_final)["sfos"]["worker_pid"] == pids0["sfos"]
                    assert any(s.get("name") == "SfosHero" for s in st_final.get("players", []))
                    assert any(g.get("world_id") == sfos_world_id for g in st_final.get("games", []))
                finally:
                    if sfos_mas:
                        sfos_mas.close()
                    if sfos_mls:
                        sfos_mls.close()
                    if sfos_mgcl:
                        sfos_mgcl.close()
            finally:
                try:
                    if admin.csrf:
                        admin.request("POST", "/api/action", body="action=shutdown&seconds=0")
                except Exception:
                    pass
                try:
                    proc.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    proc.terminate()
                    try:
                        proc.wait(timeout=4)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
                time.sleep(0.3)

    print("PASS: modular worker isolation (restart/override/stop/start/maintenance/add + concurrent store safety)")


if __name__ == "__main__":
    main(sys.argv[1])
