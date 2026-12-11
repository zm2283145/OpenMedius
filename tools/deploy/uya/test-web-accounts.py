"""Check web/game account interoperability with two local server processes in an isolated network namespace."""

from contextlib import contextmanager
import http.cookiejar
import json
import os
from pathlib import Path
import runpy
import secrets
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPCookieProcessor, Request, build_opener


WIRE = runpy.run_path(str(Path(__file__).with_name("check-login.py")))
FIXTURES = Path(__file__).resolve().parents[3] / "tests" / "online_server_tests.cpp"
PLAYER = "http://127.0.0.1:10082"


@contextmanager
def process(command, directory, env, log_path):
    with log_path.open("w") as log, subprocess.Popen(
            command, cwd=directory, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT) as child:
        try:
            yield
        except Exception:
            print(log_path.read_text(errors="replace"), file=sys.stderr)
            raise
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=5)


def write_json(path, obj):
    path.write_text(json.dumps(obj), encoding="ascii")


class Portal:
    def __init__(self):
        self.jar = http.cookiejar.CookieJar()
        self.client = build_opener(HTTPCookieProcessor(self.jar))
        self.csrf = None

    def call(self, path, fields=None, status=200, *, csrf=True):
        headers = {"X-Omega-Player": "1", "Origin": PLAYER}
        if fields is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            if csrf:
                headers["X-CSRF-Token"] = self.csrf
        req = Request(PLAYER + path, None if fields is None else urlencode(fields).encode(), headers)
        try:
            result = self.client.open(req, timeout=7)
        except HTTPError as ex:
            result = ex
        with result:
            data = json.load(result)
            assert result.code == status, (path, result.code, data)
        if "csrf" in data:
            self.csrf = data["csrf"]
        return data


def main(native, horizon, source):
    with tempfile.TemporaryDirectory(prefix="om-web-auth-") as temporary:
        root = Path(temporary)
        control = root / "controls"
        (control / "auth").mkdir(parents=True)
        config = root / "config"
        config.mkdir()
        write_json(config / "db.config.json", {"SimulatedMode": True, "SimulatedEncryptionKey": secrets.token_hex(32)})
        settings = {"UsePublicIp": True, "PublicIpOverride": "127.0.0.1", "PluginsPath": "no-plugins"}
        write_json(config / "medius.json", dict(settings, NATIp="127.0.0.1"))
        write_json(config / "dme.json", dict(settings, ApplicationIds=[10683, 10684]))
        env = dict(os.environ, OPENMEDIUS_UYA_CONTROL_DIR=str(control))
        native_dir = root / "native"
        native_dir.mkdir()
        native_args = [native, "--data-dir", str(native_dir), "--bind", "127.0.0.1", "--port", "0",
                       "--original-port", "off", "--nat-port", "off", "--player-web", "--player-web-port", "10082"]
        horizon_args = [horizon]
        portal = Portal()
        user, password = "web" + secrets.token_hex(5), secrets.token_hex(12)
        credentials = dict(game_id="rcuya", name=user, password=password)
        with process(native_args, root, env, root / "native.log"):
            with process(horizon_args, root, env, root / "horizon.log"):
                deadline = time.monotonic() + 25
                while True:
                    try:
                        menu = portal.call("/api/uya/menu")
                        if menu["auth_available"]:
                            break
                    except URLError:
                        pass
                    assert time.monotonic() < deadline, "account socket did not come up"
                    time.sleep(0.1)
                assert not portal.call("/api/session")["authenticated"]
                registration = dict(credentials, accept="yes", uya_policy=menu["uya_policy"])
                portal.call("/api/register", registration, status=403, csrf=False)
                portal.call("/api/register", dict(registration, uya_policy="stale"), status=400)
                portal.call("/api/login", credentials, status=403)
                portal.call("/api/register", registration)
                portal.call("/api/register", dict(registration, name=user.upper()), status=409)
                portal.call("/api/login", dict(credentials, password="wrong"), status=403)
                cookie_before = next(iter(portal.jar)).value
                portal.call("/api/login", dict(credentials, name=user.upper()))
                assert next(iter(portal.jar)).value != cookie_before
                session = portal.call("/api/session")
                account_id = session["account"]["id"]
                assert account_id > 0 and session["account"]["name"] == user
                assert session["account"]["game_id"] == "rcuya" and session["authenticated"]
                assert WIRE["login"]("127.0.0.1", "127.0.0.1", source, FIXTURES,
                                     credentials=(user, password)) == account_id
                portal.call("/api/me", status=401)
                portal.call("/api/logout", {})
                assert not portal.call("/api/session")["authenticated"]
                native_fields = dict(credentials, game_id="sfos")
                portal.call("/api/login", native_fields, status=403)
                policy = portal.call("/api/policy")["version"]
                portal.call("/api/register", dict(native_fields, accept="yes", policy_version=policy))
                portal.call("/api/login", native_fields)
                assert portal.call("/api/session")["account"]["game_id"] == "sfos"
                assert portal.call("/api/me")["name"] == user
            (control / "auth" / "accounts.sock").unlink(missing_ok=True)
            portal.call("/api/login", credentials, status=503)
            with process(horizon_args, root, env, root / "horizon-restart.log"):
                deadline = time.monotonic() + 20
                while not portal.call("/api/uya/menu")["auth_available"]:
                    assert time.monotonic() < deadline, "account socket did not return after restart"
                    time.sleep(0.1)
                portal.call("/api/login", credentials)
                assert portal.call("/api/session")["account"]["id"] == account_id
        print("Portal-created account survived a Horizon restart and worked with both UYA region IDs.")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], Path(sys.argv[3]))
