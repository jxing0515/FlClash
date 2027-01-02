import errno
import fcntl
import hmac
import http.server
import json
import os
from pathlib import Path
import pwd
import secrets
import signal
import socket
import socketserver
import struct
import subprocess
import time

import web_rpc


ROOT = Path(__file__).resolve().parent
DATA = Path(os.environ["TRIM_PKGVAR"]).resolve()
STATE = DATA / "state"
DOOR = STATE / "FlClash/host.json"
PREFIX = "/app/flclash"


class Gateway(socketserver.ThreadingUnixStreamServer):
    state = STATE

    def verify_request(self, request, address):
        _, uid, _ = struct.unpack("3i", request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        try:
            return uid in (0, os.getuid()) or pwd.getpwuid(uid).pw_name in ("nginx", "www-data")
        except KeyError:
            return False


class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, request, address, server):
        request.settimeout(15)
        super().__init__(request, ("local", 0), server, directory=ROOT / "web")

    def parse_request(self):
        if not super().parse_request():
            return False
        self.user = self.headers.get("X-Trim-Userid", "")
        if (self.headers.get_all("X-Trim-Isadmin") != ["true"] or not self.user.isdecimal()
                or self.headers.get_all("X-Trim-Userid") != [self.user]):
            self.send_error(403)
            return False
        if self.path == PREFIX:
            self.send_response(302)
            self.send_header("Location", PREFIX + "/")
            self.end_headers()
            return False
        if not self.path.startswith(PREFIX + "/"):
            self.send_error(404)
            return False
        self.path = self.path[len(PREFIX):]
        return True

    def list_directory(self, path):
        self.send_error(404)

    def token(self, origin):
        return hmac.digest(self.server.secret, f"{self.user}:{origin}".encode(), "sha256").hex()

    def do_GET(self):
        if self.path != "/rpc/token":
            return super().do_GET()
        # fnOS rewrites Host without the port. Bind to the browser origin instead.
        origin = self.headers.get("X-FlClash-Origin", "")
        if (not origin.startswith(("https://", "http://"))
                or self.headers.get("Origin", origin) != origin
                or self.headers.get("Sec-Fetch-Site", "same-origin") != "same-origin"):
            return self.send_error(403, "Invalid token origin")
        body = self.token(origin).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        origin = self.headers.get("Origin", "")
        token = self.headers.get("X-FlClash-Token", "").encode()
        if (not origin or self.headers.get_all("Origin") != [origin]
                or self.headers.get("Sec-Fetch-Site", "same-origin") != "same-origin"
                or not hmac.compare_digest(token, self.token(origin).encode())):
            return self.send_error(403, "Invalid RPC origin or token")
        if self.headers.get("X-FlClash") != "rpc" or self.headers.get("Transfer-Encoding"):
            return self.send_error(403, "Invalid RPC headers")
        web_rpc.post(self)


def cli(*args):
    return json.loads(subprocess.check_output(["./bin/flc", *args, "--json"], timeout=15))


def needs_fallback():
    with socket.socket() as probe:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind(("127.0.0.1", 7890))
            return False
        except OSError as error:
            if error.errno != errno.EADDRINUSE:
                raise
        try:
            probe.bind(("127.0.0.1", 17890))
            return True
        except OSError as error:
            if error.errno != errno.EADDRINUSE:
                raise
            return False


def begin(port):
    with socket.socket(socket.AF_UNIX) as sock:
        web_rpc.connect(sock, STATE)
        calls = [
            ("host.hello", {"protocol": {"min": 1, "max": 1}, "client": {"name": "flc", "version": ""}}),
        ]
        if port == 7890 and needs_fallback():
            calls.append(("settings.edit", {"set": {"/patchClashConfig/mixed-port": 17890}}))
            calls.append(("settings.flush", {}))
        calls.append(("run.begin", {"after_crash": False}))
        for i, (method, params) in enumerate(calls, 1):
            body = json.dumps(dict(jsonrpc="2.0", id=i, method=method, params=params))
            web_rpc.send(sock, body.encode())
            while True:
                reply = json.loads(web_rpc.receive(sock))
                if reply.get("id") == i:
                    if "result" not in reply:
                        raise RuntimeError(f"Host startup failed: {method}")
                    break


def serve():
    if os.getuid() == 0:
        raise SystemExit("Requires package user")
    os.chdir(ROOT)
    os.umask(0o077)
    os.environ.update(HOME=str(DATA), XDG_DATA_HOME=str(STATE), XDG_CONFIG_HOME=str(DATA / "config"),
                      XDG_CACHE_HOME=str(DATA / "cache"), XDG_RUNTIME_DIR=str(DATA))
    lock = (DATA / "gateway.pid").open("a+")
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    lock.truncate(0)
    lock.write(str(os.getpid()))
    lock.flush()
    stopping = False

    def stop(*_):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, stop)
    prefs = STATE / "FlClash/shared_preferences.json"
    port = 7890
    if prefs.exists():
        config = json.loads(prefs.read_bytes())["flutter.config"]
        if isinstance(config, str):
            config = json.loads(config)
        patch = config["patchClashConfig"]
        port = patch["mixed-port"]
        if config["networkProps"]["systemProxy"] is not False or patch["tun"]["enable"] is not False:
            raise RuntimeError("System proxy and TUN require a supported system service")
    endpoint = ROOT / "app.sock"
    if endpoint.is_socket():
        endpoint.unlink()
    given = json.loads(subprocess.check_output(["./headless.sh", "startup-info"]))
    given["home"] = {key: str(DATA / path) for key, path in given["home"].items()}
    given["device"]["developer_build"] = False
    with Gateway(str(endpoint), Handler) as server:
        server.sessions = {}
        server.secret = secrets.token_bytes(32)
        server.timeout = 0.5
        host = subprocess.Popen(["./FlClashHost"], stdin=subprocess.PIPE)
        try:
            with host.stdin:
                host.stdin.write(json.dumps(given).encode())
            for _ in range(100):
                if host.poll() is not None or stopping:
                    return
                if DOOR.is_file():
                    break
                time.sleep(0.1)
            else:
                raise RuntimeError("Host startup timed out")
            cli("system-proxy", "off")
            cli("tun", "off")
            if not cli("profile")["profiles"]:
                cli("profile", "add", "--file", str(ROOT / "local.yaml"), "--name", "Local")
            status = cli("status")
            if status["system_proxy"] != "off" or status["tun"] != "off":
                raise RuntimeError("Unsafe network settings")
            begin(port)
            endpoint.chmod(0o666)
            while not stopping and host.poll() is None:
                server.handle_request()
        finally:
            endpoint.unlink(missing_ok=True)
            if host.poll() is None:
                subprocess.run(["./FlClashHost", "--quit"], timeout=10, check=True)
                host.wait(timeout=10)


if __name__ == "__main__":
    serve()
