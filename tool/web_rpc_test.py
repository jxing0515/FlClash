import json
import socket

from web_rpc import Session, allowed, send, receive


assert not allowed("state.erase", {})
assert not allowed("settings.edit", {"set": {"/networkProps/systemProxy": True}})
assert not allowed("run.start", {"legacy": {}})
assert allowed("run.start", {})
a, b = socket.socketpair()
with a, b:
    session = Session(a)
    profile = 397386574146310144
    send(b, json.dumps({"result": {"snapshot": {"topics": {"currentProfileId": profile}}}}).encode())
    alias = json.loads(session.read())["result"]["snapshot"]["topics"]["currentProfileId"]
    assert 0 < alias < 2**53
    assert session.write(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "groups.count",
                                     "params": {"profile": alias}}).encode())
    assert json.loads(receive(b))["params"]["profile"] == profile
