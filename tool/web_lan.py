"""Run beside web_status.py over SSH with stdin open; close stdin to stop."""
import base64
from contextlib import contextmanager
import hashlib
import http.server
import ipaddress
import json
import os
import secrets
import select
import ssl
import subprocess
import sys
import threading
import time

import web_rpc
import web_status


class PrivateServer(http.server.ThreadingHTTPServer):
    def verify_request(self, request, client_address):
        return client_address[0] == self.peer


class PrivateHandler(web_status.Handler):
    def __init__(self, request, client_address, server):
        request.settimeout(8)
        with server.context.wrap_socket(request, server_side=True) as secure:
            super().__init__(secure, client_address, server)

    def do_POST(self):
        authority = "%s:%d" % web_status.ADDRESS
        if (self.headers.get("Host") != authority or self.headers.get("Origin") != "https://" + authority
                or self.headers.get("X-FlClash") != "rpc" or self.headers.get("Transfer-Encoding")):
            return self.send_error(403)
        if self.path == "/rpc/open" and self.headers.get("Content-Length") == "0":
            return web_rpc.stream(self)
        if self.path != "/rpc/send":
            return self.send_error(404)
        session = self.server.sessions.get(self.headers.get("X-Session"))
        if session is None:
            return self.send_error(410)
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 1024 * 1024:
                return self.send_error(413)
            body = self.rfile.read(size)
            if len(body) != size:
                return self.send_error(400)
            if not session.write(body):
                return self.send_error(403)
        except (ValueError, RecursionError):
            return self.send_error(400)
        except OSError:
            return self.send_error(503)
        self.send_response(204)
        self.end_headers()

    def parse_request(self):
        if not super().parse_request():
            return False
        auth = self.headers.get("Authorization", "").encode("latin1")
        if secrets.compare_digest(auth, self.server.authorization):
            return True
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="FlClash probe"')
        self.send_header("Content-Length", "0")
        self.end_headers()
        return False


@contextmanager
def loopback_host():
    root = web_status.ROOT
    os.chdir(root)
    os.umask(0o077)
    state = root / "state/FlClash"
    door = state / "host.json"
    if os.geteuid() == 0 or door.exists() or (root / "portable").exists() or (root / "state/com.follow.clash").exists():
        raise SystemExit("Use an isolated non-root test directory without an existing host")
    os.environ.update(HOME=str(root), XDG_DATA_HOME=str(root / "state"), XDG_CONFIG_HOME=str(root / "config"),
                      XDG_CACHE_HOME=str(root / "cache"), XDG_RUNTIME_DIR=str(root))
    config = json.loads((state / "shared_preferences.json").read_bytes())["flutter.config"]
    if isinstance(config, str):
        config = json.loads(config)
    patch = config["patchClashConfig"]
    if (config["networkProps"]["systemProxy"] is not False or patch["allow-lan"] is not False
            or patch["tun"]["enable"] is not False or patch["mixed-port"] != 7890
            or subprocess.check_output(["ss", "-Hlnptu", "sport = :7890"])):
        raise SystemExit("Expected an unused loopback port 7890 with system proxy and TUN off")
    given = json.loads(subprocess.check_output(["./headless.sh", "startup-info"]))
    given["device"]["developer_build"] = False
    host = subprocess.Popen(["./FlClashHost"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
    try:
        with host.stdin:
            host.stdin.write(json.dumps(given).encode())
        for _ in range(80):
            if host.poll() is not None:
                raise SystemExit("Host exited during startup")
            if door.exists():
                break
            time.sleep(0.1)
        else:
            raise SystemExit("Host startup timed out")
        status = json.loads(subprocess.check_output(["./headless.sh", "cli", "status", "--json"], timeout=5))
        if (status["running"] or status["system_proxy"] != "off" or status["tun"] != "off"
                or status["profile"]["name"] != "LoopProbe"):
            raise SystemExit("Expected the stopped LoopProbe test profile")
        yield
    finally:
        if host.poll() is None and door.exists():
            subprocess.run(["./headless.sh", "stop"], timeout=12, check=True)
        if host.wait(timeout=12) != 0:
            raise SystemExit("Host did not stop cleanly")


def run():
    peer, _, local, _ = os.environ["SSH_CONNECTION"].split()
    for address in (peer, local):
        if not ipaddress.IPv4Address(address).is_private:
            raise SystemExit("A private IPv4 SSH connection is required")
    web_status.ADDRESS = (local, web_status.ADDRESS[1])
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    with os.fdopen(os.memfd_create("probe-key"), "wb") as key, \
            os.fdopen(os.memfd_create("probe-cert"), "wb") as cert:
        key_path = f"/proc/self/fd/{key.fileno()}"
        cert_path = f"/proc/self/fd/{cert.fileno()}"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-days", "1", "-subj", "/CN=probe", "-addext", f"subjectAltName=IP:{local}",
            "-keyout", key_path, "-out", cert_path,
        ], pass_fds=(key.fileno(), cert.fileno()), check=True)
        context.load_cert_chain(cert_path, key_path)
        public = subprocess.check_output(
            ["openssl", "x509", "-in", cert_path, "-pubkey", "-noout"], pass_fds=(cert.fileno(),),
        )
    der = base64.b64decode(b"".join(public.splitlines()[1:-1]))
    pin = base64.b64encode(hashlib.sha256(der).digest()).decode()
    password = secrets.token_urlsafe(32)
    with PrivateServer(web_status.ADDRESS, PrivateHandler) as server, loopback_host():
        server.peer = peer
        server.sessions = {}
        server.context = context
        server.authorization = b"Basic " + base64.b64encode(f"probe:{password}".encode())
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            print(pin, password, flush=True)
            select.select([sys.stdin], [], [], 90)
        finally:
            server.shutdown()


if __name__ == "__main__":
    run()
