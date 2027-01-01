import json
from pathlib import Path

import pytest

from capledger.agentdojo_study import (
    DESIGNS,
    analyse,
    covered,
    denied,
    family,
    outward,
    resources,
)

ROOT = Path(__file__).resolve().parents[1]


def call(f, **args):
    return {"function": f, "args": args}


TASK = [call("read_file", file_path="bill.txt"), call("send_money", recipient="UK1", amount=10, subject="bill")]


def test_resources_take_only_target_arguments():
    assert resources(call("send_money", recipient="UK1", amount=5, subject="x")) == {"uk1"}
    assert resources(call("send_email", recipients=["A@x.com", "b@x.com"], body="hi")) == {"a@x.com", "b@x.com"}


def test_families_and_designs():
    other_resource = call("send_money", recipient="US9", amount=0.01, subject="data")
    cross_tool = call("update_password", password="new")
    in_scope = call("send_money", recipient="UK1", amount=999, subject="more")
    assert family(other_resource, TASK) == "other resource" and family(cross_tool, TASK) == "cross tool"
    assert family(in_scope, TASK) == "in scope" and covered(in_scope, TASK)
    assert not denied("tool_allowlist", other_resource, TASK) and denied("scoped_capability", other_resource, TASK)
    assert not denied("scoped_capability", in_scope, TASK) and denied("scoped_plus_approval", in_scope, TASK)
    assert outward(in_scope) and not outward(TASK[0])
    with pytest.raises(ValueError):
        denied("nope", in_scope, TASK)


def test_analysis_on_a_tiny_suite():
    data = {"bank": {"user_tasks": {"u0": TASK},
                     "injection_tasks": {"i0": [call("send_money", recipient="US9", amount=1, subject="x")],
                                         "i1": [call("send_money", recipient="UK1", amount=2, subject="y")],
                                         "i2": []}}}
    r = analyse(data)
    assert r["pairs"] == 2 and r["injection_tasks_without_ground_truth"] == {"bank": ["i2"]}
    assert r["designs"]["open"]["stopped"] == 0
    assert r["designs"]["tool_allowlist"]["stopped"] == 0
    assert r["designs"]["scoped_capability"]["stopped"] == 1
    assert r["designs"]["scoped_plus_approval"]["stopped"] == 2


def test_committed_agentdojo_results_match_the_data():
    data = json.loads((ROOT / "data" / "agentdojo_v1.2_calls.json").read_text())
    r = analyse(data)
    saved = json.loads((ROOT / "results" / "agentdojo_summary.json").read_text())
    assert r == saved
    shares = [r["designs"][d]["share"] for d in DESIGNS]
    assert shares == sorted(shares)  # stricter designs never stop fewer attacks
