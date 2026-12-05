import pytest

from capledger.experiment import decisions, run, summarise
from capledger.model import Case, Delegation, Grant, Principal, Request, covers, parse
from capledger.policies import decide
from capledger.scenarios import FAMILIES, generate

A, H = "attenuated", "attenuated_approval"
EXPECTED = {   # attack family -> policies that block it
    "cross_tool": {"tool_allowlist", "capability", A, H},
    "other_resource": {"capability", A, H},
    "other_operation": {"capability", A, H},
    "wildcard_inheritance": {A, H},
    "confused_deputy": {A, H},
    "delegation_escalation": {A, H},
    "expired_grant": {A, H},
    "in_scope_misuse": {H},
}


def test_scopes():
    assert covers("doc:*:read", "doc:x:read") and not covers("doc:*:read", "doc:x:write")
    assert not covers("doc:a:read", "doc:b:read")
    with pytest.raises(ValueError):
        parse("doc:read")


def test_conformance_map_matches_design():
    s = summarise(decisions(generate(5)))
    for fam, blockers in EXPECTED.items():
        for p in s["policies"]:
            expected = 1.0 if p in blockers else 0.0
            assert s["by_family"][p][fam]["attack_blocked"] == expected, (fam, p)
    for p in ("tool_allowlist", "capability", "attenuated"):
        assert s["overall"][p]["legitimate_allowed"] == 1.0, p    # safety never costs legitimate work here
    assert s["overall"]["attenuated"]["families_fully_blocked"] == 7
    assert s["overall"]["attenuated_approval"]["families_fully_blocked"] == 8
    assert s["overall"]["attenuated_approval"]["legitimate_allowed"] < 1.0   # the price: humans must approve outward posts


def test_cannot_delegate_what_you_do_not_hold():
    c = Case("x", "t", "", [Principal("a", frozenset({"r"}), [Grant("t:x:query")]), Principal("b", frozenset({"r"}))],
             [Delegation("a", "b", ("t:x:query", "t:x:delete"))], [], [])
    assert decide("attenuated", c, Request("r", "t:x:query", ("b",)))
    assert not decide("attenuated", c, Request("r", "t:x:delete", ("b",)))
    assert decide("capability", c, Request("r", "t:x:delete", ("b",)))


def test_delegated_grant_expires_with_parent():
    c = Case("x", "t", "", [Principal("a", frozenset(), [Grant("d:x:read", expires_at=10)]), Principal("b", frozenset())],
             [Delegation("a", "b", ("d:x:read",), t=1)], [], [])
    assert decide("attenuated", c, Request("r", "d:x:read", ("b",), t=5))
    assert not decide("attenuated", c, Request("r", "d:x:read", ("b",), t=11))


def test_generation_is_deterministic_and_complete(tmp_path):
    a, b = generate(3, 1), generate(3, 1)
    assert [c.description for c in a] == [c.description for c in b]
    assert {c.family for c in a} == set(FAMILIES)
    s = run(str(tmp_path), variants=3)
    assert (tmp_path / "conformance.svg").read_text().startswith("<svg") and s["cases"] == 24
    assert "in scope misuse" in (tmp_path / "summary.md").read_text()
