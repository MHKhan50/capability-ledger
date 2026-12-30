import pytest

from capledger import runtime as r
from capledger.cli import tools


def make():
    clock = [1000.0]
    return r.Ledger(lambda: clock[0]), clock


def test_delegation_revocation_and_record(tmp_path):
    led, clock = make()
    g = led.issue("planner", "doc:*:read", days=1)
    d = led.delegate(g.id, "reader", "doc:report:read", days=10)
    assert d.expires_at == g.expires_at
    with pytest.raises(PermissionError):
        led.delegate(d.id, "x", "doc:other:read")
    assert led.holds(["planner", "reader"], "doc:report:read") is None
    assert led.holds(["intruder", "reader"], "doc:report:read") == "intruder"
    clock[0] += 5
    assert sorted(led.revoke(g.id)) == [g.id, d.id] and led.holds("reader", "doc:report:read") == "reader"
    assert led.holdings("reader", t=1001.0) and not led.holdings("reader")
    assert [e.id for e in led.chain_of(d.id)] == [g.id, d.id]
    ok, _ = led.verify()
    assert ok
    led.save(tmp_path / "l.json")
    back = r.Ledger.load(tmp_path / "l.json")
    assert back.verify()[0]
    back.events[1]["body"]["scope"] = "doc:*:read"
    assert not back.verify()[0]


def test_use_and_stale_and_least_privilege():
    led, clock = make()
    led.issue("a", "doc:*:read", days=100)
    led.issue("a", "mail:*:send", days=100)
    assert led.use(["a"], "doc:r1:read") and not led.use(["a"], "doc:r1:write")
    clock[0] += 40 * 86400
    stale = led.stale()
    assert [e.scope for e in stale] == ["doc:*:read", "mail:*:send"] or len(stale) == 2
    lp = r.least_privilege(led, "a", ["doc:r1:read"])
    assert lp["drop"] == ["mail:*:send"] and lp["narrow"] == [{"grant": "doc:*:read", "to": ["doc:r1:read"]}]


def test_tokens_bound_attenuable_and_unforgeable():
    key = b"k" * 32
    t = r.mint(key, "agent1", "doc:*:read", expires_at=2000)
    assert r.check(key, t, "agent1", "doc:x:read", now=1000) is None
    assert "belongs to agent1" in r.check(key, t, "thief", "doc:x:read", now=1000)
    narrow = r.attenuate(t, "resource = x")
    assert r.check(key, narrow, "agent1", "doc:x:read", now=1000) is None
    assert "resource must be x" in r.check(key, narrow, "agent1", "doc:y:read", now=1000)
    a, b, s = narrow.split(".")
    stripped = ".".join([a, r._b64(b"[]"), s])
    assert "signature" in r.check(key, stripped, "agent1", "doc:y:read", now=1000)
    assert "expired" in r.check(key, t, "agent1", "doc:x:read", now=3000)
    assert "unknown caveat" in r.check(key, r.attenuate(t, "colour = red"), "agent1", "doc:x:read", now=1000)
    assert r.check(key, "junk", "agent1", "doc:x:read") == "malformed token"


def test_oauth_proof_cost_dashboard(tmp_path, capsys):
    o = r.oauth_scopes(["https://www.googleapis.com/auth/gmail.send", "weird.scope"])
    assert o["scopes"] == ["mail:*:send"] and o["unknown"] == ["weird.scope"] and o["outward"] == ["mail:*:send"]
    p = r.exhaustive_check(steps=2)
    assert p["ok"] and p["worlds"] > 100
    c = r.cost(100, 200)
    assert c["grants"] == 300 and c["check_us"] > 0
    led, _ = make()
    led.issue("a", "doc:*:read")
    assert "#5BAE5B" in r.dashboard(led)
    led.save(tmp_path / "l.json")
    assert tools(["verify", str(tmp_path / "l.json")]) == 0
    assert tools(["dashboard", str(tmp_path / "l.json"), "--out", str(tmp_path)]) == 0
    assert tools(["prove", "--steps", "1"]) == 0
    assert tools(["oauth", "Mail.Read"]) == 0 and "mail:*:read" in capsys.readouterr().out
