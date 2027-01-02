import errno
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time


root = Path.cwd()
data = Path(tempfile.mkdtemp(prefix="flc-check-"))
os.environ.update(TRIM_APPDEST=str(root / "app"), TRIM_PKGVAR=str(data),
                  TRIM_TEMP_LOGFILE=str(data / "error"))
admin = {"X-Trim-Isadmin": "true", "X-Trim-Userid": "1000"}


def request(path, auth, body=None):
    conn = http.client.HTTPConnection("nas", timeout=8)
    conn.sock = socket.socket(socket.AF_UNIX)
    conn.sock.settimeout(8)
    conn.sock.connect(str(root / "app/app.sock"))
    conn.request("GET" if body is None else "POST", "/app/flclash/" + path, body, auth)
    return conn.getresponse()


def control(action, code=0):
    result = subprocess.run(["cmd/main", action], timeout=40)
    if result.returncode != code:
        print((data / "gateway.log").read_text()[-800:])
        raise RuntimeError(action)


control("status", 3)
busy = socket.socket()
try:
    busy.bind(("127.0.0.1", 7890))
except OSError as error:
    if error.errno != errno.EADDRINUSE:
        raise
with socket.create_server(("127.0.0.1", 17890)) as previous:
    with socket.create_connection(previous.getsockname(), timeout=2) as client:
        connection, _ = previous.accept()
        connection.close()
        assert client.recv(1) == b""
for cycle in range(2):
    control("start")
    try:
        control("status")
        door = json.loads((data / "state/FlClash/host.json").read_bytes())
        endpoint = Path(door["address"])
        assert endpoint.parent == data / "FlClash", endpoint.parent
        assert endpoint.is_socket() and endpoint.stat().st_mode & 0o777 == 0o600
        assert endpoint.parent.stat().st_uid == os.getuid()
        assert endpoint.parent.stat().st_mode & 0o777 == 0o700
        assert request("", {}).status == 403
        origin = "https://nas:5667"
        challenge = {**admin, "X-FlClash-Origin": origin}
        assert request("rpc/token", {**challenge, "X-Trim-Isadmin": "false"}).status == 403
        assert request("rpc/token", {**challenge, "Sec-Fetch-Site": "cross-site"}).status == 403
        auth = request("rpc/token", challenge)
        assert auth.status == 200 and auth.getheader("Cache-Control") == "no-store"
        headers = {**admin, "Origin": origin, "X-FlClash": "rpc"}
        assert request("rpc/open", headers, b"").status == 403
        headers["X-FlClash-Token"] = auth.read().decode()
        assert request("rpc/open", {**headers, "X-Trim-Userid": "1001"}, b"").status == 403
        assert request("rpc/open", dict(headers, Origin="https://nas:9999"), b"").status == 403
        assert request("", dict(headers, **{"X-Trim-Isadmin": "false"})).status == 403
        assert b"flutter_bootstrap.js" in request("", headers).read()
        assert request("rpc/open", dict(headers, Origin="https://other"), b"").status == 403
        with request("rpc/open", headers, b"") as stream:
            assert stream.status == 200
            h = {**headers, "X-Session": stream.getheader("X-Session")}
            def rpc(i, method, params):
                body = json.dumps(dict(jsonrpc="2.0", id=i, method=method, params=params))
                assert request("rpc/send", h, body).status == 204
                while True:
                    line = stream.readline()
                    assert line
                    if line.strip():
                        response = json.loads(line)
                        if response.get("id") == i:
                            return response["result"]
            rpc(1, "host.hello", {"protocol":{"min":1,"max":1},"client":{"name":"flc","version":""}})
            status = rpc(2, "state.watch", {"credit": 1})["snapshot"]["topics"]
            assert status["currentProfileId"] and len(status["profiles"]) == cycle + 1
            assert status["networkProps"]["systemProxy"] is False
            assert status["patchClashConfig"]["allow-lan"] is False
            assert status["patchClashConfig"]["tun"]["enable"] is False
            assert status["patchClashConfig"]["mixed-port"] == 17890
            if cycle == 0:
                row = {
                    "id": 123456789, "type": "custom", "label": "Draft", "url": "",
                    "current_group_name": None, "age_secret_key": None, "last_update_date": 1798854602,
                    "auto_update_duration_millis": 86400000, "subscription_info": None,
                    "auto_update": False, "trust_inbounds": False, "selected_map": {}, "unfold_set": [],
                    "script_id": None, "exit_targets": {}, "order": None, "overrides": None,
                }
                rpc(8, "profiles.create", {"row": row})
                rpc(11, "profiles.delete", {"id": row["id"]})
                upload = request("rpc/upload", h, (root / "app/local.yaml").read_bytes())
                assert upload.status == 200, upload.status
                name = upload.read().decode()
                assert name.startswith("temp/browser-")
                row.update(type="file", id=123456790, label="Uploaded", auto_update=True)
                def create(file):
                    return json.dumps(dict(jsonrpc="2.0", id=12, method="profiles.create",
                                           params={"row": row, "file": file}))
                assert request("rpc/send", h, create("temp/settings")).status == 403
                assert request("rpc/send", h, create(name)).status == 403
                rpc(9, "resources.make_config", {"file": name, "key": ""})
                rpc(10, "profiles.create", {"row": row, "file": name})
                rpc(3, "settings.edit", {"set": {"/appSettingProps/statusCardStyle": "classic"}})
                rpc(4, "settings.flush", {})
            else:
                assert any(row["label"] == "Uploaded" for row in status["profiles"])
                assert status["appSettingProps"]["statusCardStyle"] == "classic"
            rpc(5, "run.restart", {})
            rpc(6, "run.start", {})
            for attempt in range(60):
                try:
                    with socket.create_connection(("127.0.0.1", 17890), timeout=1) as proxy:
                        proxy.sendall(b"\x05\x01\x00")
                        assert proxy.recv(2, socket.MSG_WAITALL) == b"\x05\x00"
                    break
                except ConnectionRefusedError:
                    time.sleep(0.1)
            else:
                raise AssertionError("Loopback proxy did not start")
            rpc(7, "run.stop", {})
            assert request("rpc/send", h, b'{"jsonrpc":"2.0","method":"host.quit"}').status == 403
            other = {**challenge, "X-Trim-Userid": "1001"}
            other_token = request("rpc/token", other).read().decode()
            other_headers = {**h, "X-Trim-Userid": "1001", "X-FlClash-Token": other_token}
            assert request("rpc/send", other_headers, b"{}").status == 410
    finally:
        control("stop")
    control("status", 3)
    assert not (data / "state/FlClash/host.json").exists()
busy.close()
print("lifecycle, authorization, settings, core restart and SOCKS handshake passed")
