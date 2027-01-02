"""Authenticated browser sessions to the local Concord host, one socket per tab."""
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import select
import socket
import tempfile
import threading
from urllib.parse import urlsplit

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


SERVICES = {"google", "github", "youtube", "chatgpt", "claude", "gemini", "netflix",
            "disney-plus", "prime-video", "spotify", "tiktok", "discord", "bilibili"}


def manual_targets(params):
    if params == {"outbounds": [""]}:
        return True
    names = params.get("services")
    return (params.keys() == {"services"} and isinstance(names, list) and 0 < len(names) <= len(SERVICES)
            and all(isinstance(n, str) and n in SERVICES for n in names) and len(set(names)) == len(names))


def new_profile(row, kind):
    if not isinstance(row, dict) or row.get("type") != kind:
        return False
    if (type(row.get("id")) is not int or not 0 < row["id"] < 2**53
            or not isinstance(row.get("label"), str) or len(row["label"]) > 256):
        return False
    defaults = {
        "current_group_name": None, "age_secret_key": None, "auto_update_duration_millis": 86400000,
        "subscription_info": None, "auto_update": kind != "custom", "trust_inbounds": False,
        "selected_map": {}, "unfold_set": [], "script_id": None, "exit_targets": {},
        "order": None, "overrides": None,
    }
    if row.keys() != defaults.keys() | {"id", "type", "label", "url", "last_update_date"}:
        return False
    if any(row[k] != value for k, value in defaults.items()):
        return False
    if kind != "url":
        return row["url"] == "" and type(row["last_update_date"]) is int
    return row["last_update_date"] is None and subscription_url(row["url"])


def subscription_url(url):
    if not isinstance(url, str) or len(url) > 8192 or re.search(r"[\s\x00-\x1f\\]", url):
        return False
    try:
        target = urlsplit(url)
        if (target.scheme != "https" or not target.hostname or target.username is not None
                or target.port not in (None, 443) or target.fragment):
            return False
        addresses = socket.getaddrinfo(target.hostname, 443, type=socket.SOCK_STREAM)
        return bool(addresses) and all(ipaddress.ip_address(info[4][0]).is_global for info in addresses)
    except (ValueError, OSError):
        return False


def profile_changes(changes):
    if not isinstance(changes, dict):
        return False
    for key, value in changes.items():
        if key in {"current_group_name", "unfold_set", "label", "last_update_date"}:
            continue
        if key == "url" and subscription_url(value):
            continue
        if key == "auto_update" and type(value) is bool:
            continue
        if key == "auto_update_duration_millis" and type(value) is int and value >= 60000:
            continue
        return False
    return True


def network_setting(key, value):
    if key == "/appSettingProps/autoRun":
        return type(value) is bool
    if key == "/patchClashConfig/dns":
        return isinstance(value, dict) and value.get("listen", "") == ""
    if key == "/networkProps/authentication":
        return (isinstance(value, dict) and value.keys() == {"enable", "username", "password"}
                and type(value["enable"]) is bool and isinstance(value["username"], str)
                and isinstance(value["password"], str) and ":" not in value["username"]
                and len(value["username"].encode()) <= 255 and len(value["password"].encode()) <= 255)
    if key in {"/patchClashConfig/mixed-port", "/patchClashConfig/port", "/patchClashConfig/socks-port"}:
        return type(value) is int and (1024 <= value <= 49151 or (value == 0 and not key.endswith("mixed-port")))
    if key == "/patchClashConfig/allow-lan":
        return type(value) is bool
    return key in {
        "/networkProps/appendSystemDns", "/patchClashConfig/hosts", "/patchClashConfig/ipv6",
        "/patchClashConfig/dns-override-keys", "/patchClashConfig/general-override-keys",
        "/patchClashConfig/tcp-concurrent", "/patchClashConfig/unified-delay", "/patchClashConfig/log-level",
        "/patchClashConfig/keep-alive-idle", "/patchClashConfig/keep-alive-interval",
        "/patchClashConfig/disable-keep-alive", "/patchClashConfig/find-process-mode",
        "/appSettingProps/delayTestTimeout", "/appSettingProps/closeConnections", "/appSettingProps/openLogs",
    }


def allowed(method, params, *, fnos=False):
    if fnos and method in {"groups.update", "rules.update"}:
        return (params.keys() <= {"id", "set", "unset"} and type(params.get("id")) is int
                and isinstance(params.get("set", {}), dict) and isinstance(params.get("unset", []), list)
                and bool(params.get("set") or params.get("unset")))
    if fnos and method in {"groups.move", "rules.move"}:
        return (params.keys() <= {"id", "after"} and type(params.get("id")) is int
                and ("after" not in params or type(params["after"]) is int))
    if fnos and method in {"groups.delete", "rules.delete"}:
        keys = {"ids", "profile"} if method == "groups.delete" else {"ids"}
        return (params.keys() == keys and type(params.get("profile", 0)) is int
                and isinstance(params["ids"], list) and all(type(i) is int for i in params["ids"]))
    if fnos and method == "rules.disable":
        return (params.keys() == {"profile", "rule", "disabled"} and type(params["profile"]) is int
                and type(params["rule"]) is int and type(params["disabled"]) is bool)
    if method == "groups.users":
        return params.keys() == {"name"} and isinstance(params["name"], str)
    if method == "profiles.reorder":
        ids = params.get("ids")
        return (params.keys() == {"ids"} and isinstance(ids, list) and all(type(i) is int for i in ids)
                and len(ids) == len(set(ids)))
    if method == "delays.test":
        batches = params.get("batches")
        if (params.keys() != {"batches", "queued"} or type(params["queued"]) is not bool
                or not isinstance(batches, list) or not 1 <= len(batches) <= 128):
            return False
        count = 0
        for batch in batches:
            if (not isinstance(batch, dict) or batch.keys() != {"url", "proxies"}
                    or batch["url"] != "https://www.gstatic.com/generate_204"
                    or not isinstance(batch["proxies"], list) or not batch["proxies"]
                    or not all(isinstance(name, str) and name for name in batch["proxies"])):
                return False
            count += len(batch["proxies"])
        return count <= (4096 if params["queued"] else 1)
    if method in {"trust.check", "run.apply_own"}:
        return not params
    if method in {"groups.insert", "rules.insert"}:
        return (params.keys() == {"profile", "runs"} and type(params["profile"]) is int
                and isinstance(params["runs"], list) and bool(params["runs"]))
    if method == "probe.refresh":
        return manual_targets(params)
    if method == "resources.add":
        return (params.keys() == {"kind", "row"} and params["kind"] == "subscription"
                and new_profile(params["row"], "url"))
    if method == "resources.update":
        return params.keys() == {"kind", "id"} and params["kind"] == "profile" and type(params["id"]) is int
    if method == "profiles.create":
        return params.keys() == {"row"} and new_profile(params["row"], "custom")
    if method == "overrides.names":
        return params.keys() == {"overrides"} and params["overrides"] in (None, {})
    if method in {"proxies.list", "rule_sets.list"}:
        return not params
    if method in {"rules.list", "groups.list", "rules.disabled", "rules.added", "dialers.list"}:
        return params.keys() == {"profile"} and type(params["profile"]) is int
    if method == "remembered.put":
        if params.keys() == {"key", "value"} and params["key"] == "mitm_trust":
            return params["value"] == '{"ca":null,"trust":"notGenerated"}'
        return (params.keys() == {"key", "value"} and params["key"] == "has_module"
                and params["value"] in ("true", "false"))
    if method == "records.watch":
        return params.keys() == {"credit"} and type(params["credit"]) is int and 0 <= params["credit"] <= 4
    if method in {"modules.list", "probe.watch", "mitm.certificate", "resources.update_profiles"}:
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
                "/appSettingProps/locale", "/appSettingProps/trafficStatistics",
                "/appSettingProps/usagePeriod", "/appSettingProps/requestsView",
                "/appSettingProps/tableColumnWidths", "/appSettingProps/onlyStatisticsProxy",
            }
            or key.startswith(("/themeProps/", "/proxiesStyleProps/"))
            or (fnos and network_setting(key, changes[key])) for key in changes
        ))
    if method == "profiles.update":
        return params.keys() == {"id", "set"} and type(params["id"]) is int and profile_changes(params["set"])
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


def redact(message, session):
    result = message.get("result")
    if isinstance(result, dict) and isinstance(result.get("certificate"), dict):
        cert = result["certificate"]
        public = ("pem", "fingerprint", "subject", "not-before", "not-after")
        result["certificate"] = {k: cert[k] for k in public if k in cert}
    rows = result.get("result") if isinstance(result, dict) else None
    if isinstance(rows, list):
        for row in rows:
            if isinstance(row, dict) and "profile_id" not in row and isinstance(row.get("definition"), dict):
                definition = row["definition"]
                row["definition"] = {key: definition[key] for key in ("name", "type") if key in definition}
            if isinstance(row, dict) and "behavior" in row and "url" in row:
                row["url"] = ""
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
        if "profiles" in topics:
            session.profiles = {session.original.get(row["id"], row["id"]): row["type"] for row in topics["profiles"]}
        for row in topics.get("profiles", []):
            row.update(url="", age_secret_key="")


class Session:
    def __init__(self, sock, *, fnos=False):
        self.fnos = fnos
        self.sock = sock
        self.lock = threading.Lock()
        self.ids = {}
        self.original = {}
        self.uploads = {}
        self.checking = {}
        self.checked = set()
        self.creating = {}
        self.pending = set()
        self.drafts = set()
        self.profiles = {}
        self.closed = False

    def local_profile(self, state, body):
        alias = json.loads(body)
        if type(alias) is not int:
            raise ValueError
        profile = self.original.get(alias, alias)
        if self.profiles.get(profile) != "file":
            raise ValueError
        path = state / "FlClash/profiles" / f"{profile}.yaml"
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as source:
            content = source.read(8 * 1024 * 1024 + 1)
        if len(content) > 8 * 1024 * 1024:
            raise ValueError
        return content


    def upload(self, state, body):
        temp = state / "FlClash/temp"
        with self.lock:
            if self.closed or len(self.uploads) >= 8:
                raise ValueError
            with tempfile.NamedTemporaryFile(dir=temp, prefix="browser-", delete=False) as file:
                path = Path(file.name)
                name = "temp/" + path.name
                self.uploads[name] = path
                file.write(body)
                return name.encode()

    def close(self):
        with self.lock:
            self.closed = True
            for path in self.uploads.values():
                path.unlink(missing_ok=True)

    def staged(self, method, params):
        name = params.get("file")
        if not isinstance(name, str) or name not in self.uploads:
            return False
        if method == "resources.make_config":
            return params.keys() == {"file", "key"} and isinstance(params["key"], str)
        if method == "profiles.update" and name in self.checked:
            return (params.keys() <= {"id", "set", "file", "expect"} and type(params.get("id")) is int
                    and self.profiles.get(params["id"]) == "file" and isinstance(params.get("expect"), dict)
                    and params["expect"].keys() == {"url", "last_update_date"} and params["expect"]["url"] == ""
                    and profile_changes(params.get("set", {})) and "url" not in params.get("set", {}))
        return (method == "profiles.create" and params.keys() == {"row", "file"}
                and name in self.checked and new_profile(params["row"], "file"))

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
        with self.lock:
            self.pending.discard(message.get("id"))
            name = self.checking.pop(message.get("id"), None)
            if name and "result" in message:
                self.checked.add(name)
            draft = self.creating.pop(message.get("id"), None)
            if draft and "result" in message:
                self.drafts.add(draft)
            redact(message, self)
        return json.dumps(message, separators=(",", ":")).encode() + b"\n"

    def write(self, body):
        message = json.loads(body.decode(), parse_int=lambda s: self.original.get(int(s), int(s)))
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            raise ValueError
        method = message.get("method")
        params = message.get("params", {})
        if not isinstance(method, str) or not isinstance(params, dict):
            raise ValueError
        manual = method == "probe.manual" and manual_targets(params)
        if manual:
            message.update(method="probe.watch", params={**params, "shown": True})
        elif method == "probe.watch":
            # An empty target set keeps cached status without scheduling external checks.
            message["params"] = params = {}
        with self.lock:
            request_id = message.get("id")
            if request_id is not None and (type(request_id) is not int or request_id in self.pending):
                return False
            discard = (method == "profiles.delete" and params.keys() == {"id"} and type(params["id"]) is int
                       and (params["id"] in self.drafts or
                            (self.fnos and len(self.profiles) > 1 and params["id"] in self.profiles)))
            if not (manual or discard or allowed(method, params, fnos=self.fnos) or self.staged(method, params)):
                return False
            if method == "profiles.create" and "file" not in params:
                if type(message.get("id")) is not int:
                    return False
                self.creating[message["id"]] = params["row"]["id"]
            if (discard or method == "profiles.update") and type(params.get("id")) is int:
                self.drafts.discard(params["id"])
            if method in {"groups.insert", "rules.insert"}:
                self.drafts.discard(params["profile"])
            if method == "resources.make_config":
                if type(message.get("id")) is not int:
                    return False
                self.checking[message["id"]] = params["file"]
            if method in {"profiles.create", "profiles.update"} and "file" in params:
                self.checked.remove(params["file"])
            if request_id is not None:
                self.pending.add(request_id)
            send(self.sock, json.dumps(message, allow_nan=False).encode())
        return True


def post(handler):
    if handler.path == "/rpc/open" and handler.headers.get_all("Content-Length", ["0"]) == ["0"]:
        return stream(handler)
    file_call = handler.path in ("/rpc/upload", "/rpc/profile") and hasattr(handler.server, "state")
    if handler.path != "/rpc/send" and not file_call:
        return handler.send_error(404)
    session = handler.server.sessions.get((getattr(handler, "user", None), handler.headers.get("X-Session")))
    if session is None:
        return handler.send_error(410)
    try:
        size = int(handler.headers.get("Content-Length", "0"))
        if not 0 < size <= (8 if handler.path == "/rpc/upload" else 1) * 1024 * 1024:
            return handler.send_error(413)
        body = handler.rfile.read(size)
        if len(body) != size:
            return handler.send_error(400)
        if file_call:
            action = session.upload if handler.path == "/rpc/upload" else session.local_profile
            content = action(handler.server.state, body)
            handler.send_response(200)
            handler.send_header("Content-Type", "application/octet-stream")
            handler.send_header("X-Content-Type-Options", "nosniff")
            handler.send_header("Content-Length", str(len(content)))
            handler.send_header("Cache-Control", "no-store")
            handler.end_headers()
            return handler.wfile.write(content)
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
        session = Session(sock, fnos=hasattr(handler.server, "state"))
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
            session.close()
