"""Authenticated browser sessions to the local Concord host, one socket per tab."""
import hmac
import json
import re
import secrets
import select
import socket
import threading

from web_status import ROOT


METHODS = {
    "host.hello", "state.watch", "$/credit", "$/cancel", "ui.focused",
    "core.capabilities", "core.stats", "proxy.watch", "traffic.watch",
    "connection.watch", "events.watch", "dns.watch", "log.watch", "delays.watch",
    "groups.count", "groups.names", "provider.list", "provider.get", "rule.list",
    "usage.days", "usage.hours", "usage.ranking", "usage.recorded", "usage.name_count",
    "usage.collect", "icon_sets.list", "run.stop", "run.pick", "run.apply",
    "settings.flush", "run.apply_later",
}


def allowed(method, params):
    if method == "remembered.put":
        return (params.keys() == {"key", "value"} and params["key"] == "has_module"
                and params["value"] in ("true", "false"))
    if method == "records.watch":
        return params.keys() == {"credit"} and type(params["credit"]) is int and 0 <= params["credit"] <= 4
    if method in {"modules.list", "probe.watch"}:
        return not params
    if method in {"run.start", "run.restart"}:
        return not params
    if method == "settings.edit":
        changes = params.get("set")
        return (params.keys() == {"set"} and isinstance(changes, dict) and bool(changes) and all(
            key in {
                "/currentProfileId", "/patchClashConfig/mode", "/appSettingProps/sidebarExpanded",
                "/appSettingProps/dashboardWidgets", "/appSettingProps/dashboardSlots",
                "/appSettingProps/dashboardSwitches", "/appSettingProps/statusCardStyle",
                "/appSettingProps/statusCardExitAddress", "/appSettingProps/memoryTrend",
            }
            or key.startswith(("/themeProps/", "/proxiesStyleProps/")) for key in changes
        ))
    if method == "profiles.update":
        return (params.keys() == {"id", "set"} and isinstance(params["set"], dict)
                and params["set"].keys() <= {"current_group_name", "unfold_set", "label"})
    return method in METHODS


def send(sock, body):
    sock.sendall(len(body).to_bytes(4, "little") + body)


def receive(sock):
    def exact(size):
        data = bytearray()
        while len(data) < size:
            part = sock.recv(size - len(data))
            if not part:
                raise EOFError
            data.extend(part)
        return bytes(data)
    length = int.from_bytes(exact(4), "little")
    if not 0 < length <= 64 * 1024 * 1024:
        raise ValueError("Invalid frame length")
    return exact(length)


def connect(sock, state=ROOT / "state"):
    door = json.loads((state / "FlClash/host.json").read_bytes())
    if not re.fullmatch("[a-f0-9]{32}", door["token"]):
        raise ValueError("Invalid host token")
    sock.settimeout(5)
    sock.connect(door["address"])
    nonce = secrets.token_bytes(16)
    send(sock, nonce)
    reply = receive(sock)
    def proof(role):
        data = b"concord-ipc/1" + bytes([role]) + nonce + reply[:16]
        return hmac.digest(door["token"].encode(), data, "sha256")
    if not hmac.compare_digest(reply[16:], proof(2)):
        raise ValueError("Host authentication failed")
    send(sock, proof(1))


def redact(message):
    result = message.get("result")
    rows = result.get("result") if isinstance(result, dict) else None
    if isinstance(rows, list):
        for row in rows:
            if isinstance(row, dict) and "asks_consent" in row:
                row.update(url=None, user_agent=None, icon=None, arguments={}, resources={}, system=None)
    params = message.get("params", {})
    changes = params.get("data", []) if isinstance(params, dict) else []
    if isinstance(result, dict) and "snapshot" in result:
        changes = [result["snapshot"]]
    if not isinstance(changes, list):
        return
    for change in changes:
        if not isinstance(change, dict) or not isinstance(change.get("topics"), dict):
            continue
        topics = change["topics"]
        for key in ("password", "mcp_handed", "davProps"):
            if key in topics:
                topics[key] = None
        for key in ("mcp", "tailscale"):
            if key in topics:
                topics[key] = {}
        for row in topics.get("profiles", []):
            row.update(url="", age_secret_key="")


class Session:
    def __init__(self, sock):
        self.sock = sock
        self.lock = threading.Lock()
        self.ids = {}
        self.original = {}

    def browser_int(self, text):
        number = int(text)
        if abs(number) < 2**53:
            return number
        # Snowflake row IDs cannot round-trip through a JavaScript Number.
        if number not in self.ids:
            alias = 2**53 - 1 - len(self.ids)
            self.ids[number] = alias
            self.original[alias] = number
        return self.ids[number]

    def read(self):
        message = json.loads(receive(self.sock), parse_int=self.browser_int)
        redact(message)
        return json.dumps(message, separators=(",", ":")).encode() + b"\n"

    def write(self, body):
        message = json.loads(body.decode(), parse_int=lambda s: self.original.get(int(s), int(s)))
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            raise ValueError
        method = message.get("method")
        params = message.get("params", {})
        if not isinstance(method, str) or not isinstance(params, dict):
            raise ValueError
        if method == "probe.watch":
            # An empty target set keeps cached status without scheduling external checks.
            message["params"] = params = {}
        if not allowed(method, params):
            return False
        with self.lock:
            send(self.sock, json.dumps(message, allow_nan=False).encode())
        return True


def post(handler):
    if handler.path == "/rpc/open" and handler.headers.get_all("Content-Length", ["0"]) == ["0"]:
        return stream(handler)
    if handler.path != "/rpc/send":
        return handler.send_error(404)
    session = handler.server.sessions.get((getattr(handler, "user", None), handler.headers.get("X-Session")))
    if session is None:
        return handler.send_error(410)
    try:
        size = int(handler.headers.get("Content-Length", "0"))
        if not 0 < size <= 1024 * 1024:
            return handler.send_error(413)
        body = handler.rfile.read(size)
        if len(body) != size:
            return handler.send_error(400)
        if not session.write(body):
            return handler.send_error(403)
    except (ValueError, RecursionError):
        return handler.send_error(400)
    except OSError:
        return handler.send_error(503)
    handler.send_response(204)
    handler.end_headers()


def stream(handler):
    with socket.socket(socket.AF_UNIX) as sock:
        try:
            connect(sock, getattr(handler.server, "state", ROOT / "state"))
        except (OSError, ValueError, EOFError, KeyError):
            return handler.send_error(503)
        key = secrets.token_urlsafe(32)
        session = Session(sock)
        owner = (getattr(handler, "user", None), key)
        handler.server.sessions[owner] = session
        try:
            handler.send_response(200)
            handler.send_header("Content-Type", "application/x-ndjson")
            handler.send_header("Cache-Control", "no-store")
            handler.send_header("X-Accel-Buffering", "no")
            handler.send_header("X-Session", key)
            handler.end_headers()
            while True:
                ready, _, _ = select.select([sock], [], [], 3)
                handler.wfile.write(session.read() if ready else b"\n")
        except (OSError, ValueError, EOFError):
            pass
        finally:
            handler.server.sessions.pop(owner, None)
