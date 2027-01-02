import json
import socket

from web_rpc import Session, allowed, send, receive


assert not allowed("state.erase", {})
assert not allowed("settings.edit", {"set": {"/networkProps/systemProxy": True}})
assert allowed("settings.edit", {"set": {"/patchClashConfig/allow-lan": True}}, fnos=True)
assert not allowed("settings.edit", {"set": {"/patchClashConfig/allow-lan": True}})
assert not allowed("settings.edit", {"set": {"/patchClashConfig/tun/enable": True}}, fnos=True)
assert not allowed("settings.edit", {"set": {"/networkProps/systemProxy": True}}, fnos=True)
assert not allowed("settings.edit", {"set": {"/patchClashConfig/mixed-port": 80}}, fnos=True)
assert not allowed("settings.edit", {"set": {"/patchClashConfig/port": True}}, fnos=True)
assert allowed("settings.edit", {"set": {"/patchClashConfig/mixed-port": 27890}}, fnos=True)
batch = {"url": "https://www.gstatic.com/generate_204", "proxies": ["DIRECT"]}
assert allowed("delays.test", {"queued": False, "batches": [batch]})
assert not allowed("delays.test", {"queued": True, "batches": [dict(batch, url="http://localhost")]})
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
assert allowed("settings.edit", {"set": {"/appSettingProps/locale": "en"}})
assert allowed("mitm.certificate", {}) and not allowed("trust.install", {})
assert not allowed("profiles.delete", {"id": 1})
assert not allowed("resources.add", {"kind": "module", "row": {}})
assert allowed("probe.refresh", {"outbounds": [""]})
assert allowed("probe.refresh", {"services": ["github"]})
assert not allowed("probe.refresh", {"services": ["arbitrary"]})
assert not allowed("probe.refresh", {"qualities": ["127.0.0.1"]})
assert allowed("remembered.put", {"key": "has_module", "value": "false"})
assert not allowed("remembered.put", {"key": "other", "value": "false"})
assert not allowed("modules.list", {"url": "test"})
a, b = socket.socketpair()
with a, b:
    session = Session(a)
    assert session.write(b'{"jsonrpc":"2.0","method":"probe.watch","params":{"services":["example"]}}')
    assert json.loads(receive(b))["params"] == {}
    assert session.write(b'{"jsonrpc":"2.0","method":"probe.manual","params":{"outbounds":[""]}}')
    watch = json.loads(receive(b))
    assert watch["method"] == "probe.watch" and watch["params"] == {"shown": True, "outbounds": [""]}
    send(b, b'{"result":{"result":[{"asks_consent":0,"url":"private","arguments":{"key":"private"}}]}}')
    assert b"private" not in session.read()
    profile = 397386574146310144
    send(b, json.dumps({"result": {"snapshot": {"topics": {"currentProfileId": profile}}}}).encode())
    alias = json.loads(session.read())["result"]["snapshot"]["topics"]["currentProfileId"]
    assert 0 < alias < 2**53
    assert session.write(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "groups.count",
                                     "params": {"profile": alias}}).encode())
    assert json.loads(receive(b))["params"]["profile"] == profile
