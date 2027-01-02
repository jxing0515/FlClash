import json
import socket

from web_rpc import Session, allowed, send, receive


assert not allowed("state.erase", {})
assert not allowed("settings.edit", {"set": {"/networkProps/systemProxy": True}})
assert not allowed("run.start", {"legacy": {}})
assert allowed("run.start", {})
assert allowed("run.restart", {})
assert not allowed("run.restart", {"legacy": {}})
assert allowed("settings.edit", {"set": {"/appSettingProps/statusCardStyle": "classic"}})
assert not allowed("settings.edit", {"set": {"/appSettingProps/autoRun": True}})
assert allowed("records.watch", {"credit": 0})
assert not allowed("records.watch", {"credit": True})
assert not allowed("settings.edit", {"set": {"/patchClashConfig/mode": "rule"}, "unset": ["/networkProps"]})
assert not allowed("probe.refresh", {})
assert allowed("remembered.put", {"key": "has_module", "value": "false"})
assert not allowed("remembered.put", {"key": "other", "value": "false"})
assert not allowed("modules.list", {"url": "test"})
a, b = socket.socketpair()
with a, b:
    session = Session(a)
    assert session.write(b'{"jsonrpc":"2.0","method":"probe.watch","params":{"services":["example"]}}')
    assert json.loads(receive(b))["params"] == {}
    send(b, b'{"result":{"result":[{"asks_consent":0,"url":"private","arguments":{"key":"private"}}]}}')
    assert b"private" not in session.read()
    profile = 397386574146310144
    send(b, json.dumps({"result": {"snapshot": {"topics": {"currentProfileId": profile}}}}).encode())
    alias = json.loads(session.read())["result"]["snapshot"]["topics"]["currentProfileId"]
    assert 0 < alias < 2**53
    assert session.write(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "groups.count",
                                     "params": {"profile": alias}}).encode())
    assert json.loads(receive(b))["params"]["profile"] == profile
