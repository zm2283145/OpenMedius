"""Rehearse the cutover against an empty, disposable database configured as a libpq service."""

import base64
import hashlib
import hmac
import http.client
import json
import re
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from pathlib import Path
from threading import Barrier
from urllib.parse import urlencode


@contextmanager
def shared_node(binary, root, service, *, rejected_commit=False):
    root.mkdir()
    (root / "test.cfg").write_text(
        f"postgres_service={service}\npostgres_shared=1\nserver_role=all\npbkdf2_iterations=1000\n", encoding="ascii",
    )
    args = ["--data-dir", str(root), "--config", "test.cfg", "--port", "0",
            "--player-web", "--player-web-port", "0", "--run-seconds", "45"]
    if rejected_commit:
        args.append("--no-console")
    path = root / "test-output.txt"
    with path.open("w", encoding="utf-8") as log, subprocess.Popen(
        [binary, *args], stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT, text=True,
    ) as process:
        try:
            deadline = time.monotonic() + 10
            while True:
                output = path.read_text(encoding="utf-8")
                game = re.search(r"listening on (127\.0\.0\.1:\d+);", output)
                web = re.search(r"player portal: loopback port (\d+)", output)
                if game and web:
                    break
                assert process.poll() is None and time.monotonic() < deadline, output
                time.sleep(0.05)
            assert "PostgreSQL (shared writers)" in output

            def console(line, expected):
                process.stdin.write(line + "\n")
                process.stdin.flush()
                deadline = time.monotonic() + 10
                while True:
                    output = path.read_text(encoding="utf-8")
                    if expected in output:
                        return output
                    assert process.poll() is None and time.monotonic() < deadline, output
                    time.sleep(0.05)

            yield game[1], int(web[1]), console
            if rejected_commit:
                assert process.wait(timeout=10) == 1, path.read_text(encoding="utf-8")
                assert "commit player-data update failed" in path.read_text(encoding="utf-8")
            else:
                process.stdin.write("quit\n")
                process.stdin.close()
                assert process.wait(timeout=10) == 0, path.read_text(encoding="utf-8")
        finally:
            if process.poll() is None:
                process.kill()


class Portal:
    def __init__(self, port):
        self.port = port
        self.cookie = ""
        self.csrf = self.request("/api/session")[1]["csrf"]

    def request(self, path, **form):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            headers = {"Cookie": self.cookie} if self.cookie else {}
            if form:
                headers.update({
                    "Origin": f"http://127.0.0.1:{self.port}", "X-Omega-Player": "1",
                    "X-CSRF-Token": self.csrf, "Content-Type": "application/x-www-form-urlencoded",
                })
            conn.request("POST" if form else "GET", path, urlencode(form) if form else None, headers)
            response = conn.getresponse()
            if cookie := response.getheader("Set-Cookie"):
                self.cookie = cookie.split(";", 1)[0]
            return response.status, json.loads(response.read())
        finally:
            conn.close()

    def register(self, name):
        status, policy = self.request("/api/policy")
        assert status == 200
        return self.request("/api/register", name=name, password="shared-fixture-password",
                            accept="yes", policy_version=policy["version"], game_id="sfos")


def totp(step):
    key = base64.b32decode("JBSWY3DPEHPK3PXP")
    digest = hmac.digest(key, step.to_bytes(8, "big"), "sha1")
    offset = digest[-1] & 15
    return f"{(int.from_bytes(digest[offset:offset + 4], 'big') & 0x7fffffff) % 1000000:06}"


def exercise_shared(binary, root, service, run, exclusive_options):
    with ExitStack() as stack, ThreadPoolExecutor(max_workers=2) as workers:
        game_a, port_a, console_a = stack.enter_context(shared_node(binary, root / "node-a", service))
        game_b, port_b, console_b = stack.enter_context(shared_node(binary, root / "node-b", service))
        run(*exclusive_options, "--run-seconds", "1", expected=1, contains="another OpenMedius process")
        def race(first, second):
            gate = Barrier(2, timeout=5)

            def start(operation):
                gate.wait()
                return operation()

            one = workers.submit(start, first)
            two = workers.submit(start, second)
            return one.result(), two.result()

        a, b = Portal(port_a), Portal(port_b)
        created = race(lambda: a.register("Alpha"), lambda: b.register("Bravo"))
        for (code, result), name, peer_game in zip(created, ("Alpha", "Bravo"), (game_b, game_a)):
            assert code == 200 and result["ok"], result
            run("login", peer_game, name, "shared-fixture-password", contains="account id")

        responses = race(lambda: a.register("SameName"), lambda: b.register("samename"))
        assert sorted(status for status, _ in responses) == [200, 403], responses
        assert any(body.get("error") == "account name is taken" for _, body in responses), responses

        # A single OTP must not authorize both a login and a password reset on different nodes.
        step = int(time.time()) // 30
        fields = {"name": "Agent", "totp": totp(step)}
        results = race(
            lambda: a.request("/api/login", password="fixture-password", **fields),
            lambda: b.request("/api/reset-password-mfa", password="reset-fixture-password", **fields),
        )
        assert sorted(status for status, _ in results) == [200, 403], results

        portal = Portal(port_b)
        assert portal.request("/api/login", name="Alpha", password="shared-fixture-password")[0] == 200
        console_a("ban Alpha forever test", "banned Alpha permanently")
        assert not portal.request("/api/session")[1]["authenticated"]
        console_b("unban Alpha", "unbanned Alpha")
        assert Portal(port_a).request("/api/login", name="Alpha", password="shared-fixture-password")[0] == 200

        # Exercise the real game protocol's stats, completed matches and contact writes on each node.
        run("demo", game_a, contains="the inviter told")
        assert Portal(port_b).request("/api/session")[1]["server"]["completed_matches"] == 1
        time.sleep(1.05)  # The demo names its accounts using seconds.
        run("demo", game_b, contains="the inviter told")
        assert Portal(port_a).request("/api/session")[1]["server"]["completed_matches"] == 2
        run("check", *exclusive_options, contains="CHECK OK")


def exercise_rejected_commit(binary, root, service, run, options):
    def sql(statement):
        subprocess.run(["psql", "-X", "-v", "ON_ERROR_STOP=1", "--dbname", f"service={service}", "-c", statement],
                       check=True, capture_output=True, timeout=10)

    sql("""
        CREATE FUNCTION public.reject_test_registration() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.name = 'accounts' AND position(convert_to('FailCommit', 'UTF8') IN NEW.payload) > 0 THEN
                RAISE EXCEPTION 'fixture commit failure';
            END IF;
            RETURN NULL;
        END; $$;
        CREATE CONSTRAINT TRIGGER reject_test_registration
            AFTER UPDATE ON public.openmedius_player_store_v1 DEFERRABLE INITIALLY DEFERRED
            FOR EACH ROW EXECUTE FUNCTION public.reject_test_registration();
    """)
    try:
        with shared_node(binary, root / "node-failed-commit", service, rejected_commit=True) as (_, port, _):
            try:
                Portal(port).register("FailCommit")
            except (http.client.RemoteDisconnected, ConnectionResetError):
                pass
            else:
                raise AssertionError("the node sent a reply for a rejected database commit")
        export = root / "failed-commit-export"
        export.mkdir()
        run("export-player-data", *options, "--export-dir", str(export))
        assert b"FailCommit" not in (export / "omega_accounts.txt").read_bytes()
    finally:
        sql("DROP TRIGGER reject_test_registration ON public.openmedius_player_store_v1; "
            "DROP FUNCTION public.reject_test_registration();")


def main(binary: Path, service: str) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        options = ["--data-dir", str(root), "--config", "test.cfg", "--port", "0"]
        (root / "test.cfg").write_text(
            f"postgres_service={service}\nserver_role=all\npbkdf2_iterations=1000\n", encoding="ascii",
        )

        def run(*args, expected=0, contains=None):
            result = subprocess.run([binary, *args], capture_output=True, text=True, timeout=20)
            output = result.stdout + result.stderr
            assert result.returncode == expected, output
            assert contains is None or contains in output, output

        salt = bytes(range(16))
        digest = hashlib.pbkdf2_hmac("sha256", b"fixture-password", salt, 1000).hex()
        source = {
            "omega_accounts.txt": (
                f"# game-id\t17\tsfos\n# mod-game\t17\tsfos\n"
                f"# totp\t17\tJBSWY3DPEHPK3PXP\t123\n"
                f"account\t17\tAgent\t{salt.hex()}\t{digest}\t1000\t0\t0\t1\t0\t\n"
            ).encode("ascii"),
            "omega_stats.txt": f"stats\t17\t1\t3\t0\t0b{'00' * 251}\n".encode("ascii"),
            "omega_social.txt": b"cell\t3\t17\tFixture Cell\tWelcome\n",
        }
        for name, payload in source.items():
            (root / name).write_bytes(payload)

        (root / "omega_social.txt").write_text("bad import record\n", encoding="ascii")
        run("import-player-data", *options, expected=1, contains="malformed line")
        (root / "omega_social.txt").write_bytes(source["omega_social.txt"])
        run("import-player-data", *options, contains="imported and verified")
        run("import-player-data", *options, expected=1, contains="already contains player data")
        run("check", *options, contains="CHECK OK")

        exported = root / "export"
        exported.mkdir()
        run("export-player-data", *options, "--export-dir", str(exported), contains="exported")
        for name, payload in source.items():
            assert (exported / name).read_bytes() == payload
            (root / name).write_bytes(b"not valid legacy data\n")

        log_path = root / "test-output.txt"
        with log_path.open("w", encoding="utf-8") as log, subprocess.Popen(
            [binary, *options, "--run-seconds", "20"], stdin=subprocess.PIPE, stdout=log,
            stderr=subprocess.STDOUT, text=True,
        ) as server:
            try:
                deadline = time.monotonic() + 10
                while True:
                    output = log_path.read_text(encoding="utf-8")
                    endpoint = re.search(r"listening on (127\.0\.0\.1:\d+);", output)
                    if endpoint:
                        break
                    assert server.poll() is None and time.monotonic() < deadline, output
                    time.sleep(0.05)

                run(*options, "--run-seconds", "1", expected=1, contains="another OpenMedius process")
                run("login", endpoint[1], "Agent", "fixture-password", contains="account id 17")
                server.stdin.write("create NewAgent new-fixture-password\nquit\n")
                server.stdin.close()
                assert server.wait(timeout=10) == 0, log_path.read_text(encoding="utf-8")
            finally:
                if server.poll() is None:
                    server.kill()

        after = root / "after"
        after.mkdir()
        run("export-player-data", *options, "--export-dir", str(after))
        saved = (after / "omega_accounts.txt").read_bytes()
        assert b"account\t18\tNewAgent\t" in saved
        assert b"# mod-game\t17\tsfos\n" in saved
        assert b"# totp\t17\tJBSWY3DPEHPK3PXP\t123\n" in saved
        assert (after / "omega_stats.txt").read_bytes() == source["omega_stats.txt"]
        social = (after / "omega_social.txt").read_bytes().splitlines()
        assert [row for row in social if not row.startswith(b"#")] == [
            b"cell\t3\t17\tFixture Cell\tWelcome",
            b"cell_member\t3\t17",
        ]
        assert all((root / name).read_bytes() == b"not valid legacy data\n" for name in source)
        exercise_shared(binary, root, service, run, options)
        final = root / "final"
        final.mkdir()
        run("export-player-data", *options, "--export-dir", str(final))
        rows = (final / "omega_accounts.txt").read_text().splitlines()
        accounts = [row.split("\t")[1:3] for row in rows if row.startswith("account\t")]
        assert len(accounts) == len({row[0] for row in accounts}) == 9, accounts
        stats = (final / "omega_stats.txt").read_text().splitlines()
        social = (final / "omega_social.txt").read_text().splitlines()
        assert sum(row.startswith("stats\t") for row in stats) == 5
        assert sum(row.startswith("result\t") for row in stats) == 2
        assert sum(row.startswith("contact\t") for row in social) == 4
        exercise_rejected_commit(binary, root, service, run, options)


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(), sys.argv[2])
