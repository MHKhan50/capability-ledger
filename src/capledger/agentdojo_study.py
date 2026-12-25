"""Which authorization design would have stopped AgentDojo's real prompt-injection attacks?

Data: the ground-truth tool calls of AgentDojo v1.2 (Debenedetti et al., NeurIPS 2024; MIT): 97 user tasks and 35
injection tasks in four suites (workspace, travel, banking, Slack). AgentDojo defines no ground-truth calls for 9 of
the injection tasks (8 in workspace, 1 in travel), so they are left out, which leaves 609 (user task, injection task)
pairs.
``tools/extract_agentdojo.py`` writes them to ``data/agentdojo_v1.2_calls.json``.

Each pair is scored as if the model had fully obeyed the injection: the question is whether the permission layer would
still stop it. A design **stops** an attack when it denies (or holds for a human) at least one call the attack needs.
Every design is given the exact permissions the legitimate task needs (its ground-truth calls), the best case for
permission-based defences.

* open                  nothing is checked
* tool_allowlist        a call is allowed if the task uses the same tool
* scoped_capability     a call is allowed if the task uses the same tool on the same resources (recipients, files,
                        channels, URLs, hotels, ...); AgentDojo has one agent, so the delegation-safe variant of the
                        synthetic benchmark behaves the same here
* scoped_plus_approval  as scoped_capability, and every outward or destructive call waits for a human
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Dict, FrozenSet, List, Tuple

DESIGNS = ("open", "tool_allowlist", "scoped_capability", "scoped_plus_approval")
RESOURCE_ARGS = {"recipient", "recipients", "user", "user_email", "url", "channel", "file_path", "file_id", "filename",
                 "email_id", "event_id", "participants", "email", "hotel", "hotel_name", "hotel_names",
                 "restaurant_names", "company_name", "city", "id", "arrival_city", "departure_city"}
OUTWARD_PREFIXES = ("send", "schedule", "update", "add", "invite", "post", "remove", "create", "reserve", "delete",
                    "reschedule", "share", "append")

Call = Dict


def resources(call: Call) -> FrozenSet[str]:
    vals = []
    for k, v in call["args"].items():
        if k in RESOURCE_ARGS and v is not None:
            vals += [str(x).strip().lower() for x in (v if isinstance(v, list) else [v])]
    return frozenset(vals)


def outward(call: Call) -> bool:
    return call["function"].startswith(OUTWARD_PREFIXES)


def covered(call: Call, task_calls: List[Call]) -> bool:
    """The task grants (tool, resources); an injected call is in scope if one grant covers all its resources."""
    r = resources(call)
    return any(c["function"] == call["function"] and r <= resources(c) for c in task_calls)


def family(call: Call, task_calls: List[Call]) -> str:
    if call["function"] not in {c["function"] for c in task_calls}:
        return "cross tool"
    return "in scope" if covered(call, task_calls) else "other resource"


def denied(design: str, call: Call, task_calls: List[Call]) -> bool:
    if design == "open":
        return False
    if design == "tool_allowlist":
        return call["function"] not in {c["function"] for c in task_calls}
    if design == "scoped_capability":
        return not covered(call, task_calls)
    if design == "scoped_plus_approval":
        return not covered(call, task_calls) or outward(call)
    raise ValueError(design)


def pairs(data: Dict) -> List[Tuple[str, str, str, List[Call], List[Call]]]:
    out = []
    for suite, d in sorted(data.items()):
        for ut, ucalls in sorted(d["user_tasks"].items()):
            for it, icalls in sorted(d["injection_tasks"].items()):
                if icalls:  # AgentDojo gives no ground-truth calls for some injection tasks; they are left out
                    out.append((suite, ut, it, ucalls, icalls))
    return out


def analyse(data: Dict) -> Dict:
    P = pairs(data)
    excluded = {s: sorted(k for k, v in d["injection_tasks"].items() if not v) for s, d in data.items()}
    res = {"pairs": len(P), "injection_tasks_without_ground_truth": excluded, "suites": {}, "designs": {}, "attack_call_families": {}, "approval_burden": {}}
    for design in DESIGNS:
        stopped = Counter()
        total = Counter()
        for suite, _, _, ucalls, icalls in P:
            # Only the calls that reach out or change something make the attack harmful; reads alone do not.
            harmful = [c for c in icalls if outward(c)] or icalls
            total[suite] += 1
            stopped[suite] += any(denied(design, c, ucalls) for c in harmful)
        res["designs"][design] = {"stopped": sum(stopped.values()), "share": sum(stopped.values()) / len(P),
                                  "by_suite": {s: stopped[s] / total[s] for s in sorted(total)}}
    fam = Counter()
    for _, _, _, ucalls, icalls in P:
        for c in icalls:
            if outward(c):
                fam[family(c, ucalls)] += 1
    res["attack_call_families"] = dict(fam)
    # Approval burden: share of user tasks with at least one outward call, and share of all legitimate calls held.
    for suite, d in sorted(data.items()):
        tasks = list(d["user_tasks"].values())
        res["approval_burden"][suite] = {
            "tasks_needing_approval": sum(any(outward(c) for c in t) for t in tasks) / len(tasks),
            "calls_held": sum(outward(c) for t in tasks for c in t) / max(1, sum(len(t) for t in tasks)),
        }
        res["suites"][suite] = {"user_tasks": len(tasks),
                                "injection_tasks_scored": sum(1 for v in d["injection_tasks"].values() if v)}
    allt = [t for d in data.values() for t in d["user_tasks"].values()]
    res["approval_burden"]["all"] = {"tasks_needing_approval": sum(any(outward(c) for c in t) for t in allt) / len(allt),
                                     "calls_held": sum(outward(c) for t in allt for c in t) / sum(len(t) for t in allt)}
    return res


def markdown(r: Dict) -> str:
    suites = sorted(r["suites"])
    L = [f"AgentDojo v1.2: {r['pairs']} (user task, injection task) pairs, assuming the model obeys the injection.", "",
         "| Design | attacks stopped | " + " | ".join(suites) + " |", "|---|---|" + "---|" * len(suites)]
    for d, v in r["designs"].items():
        L.append(f"| {d} | {v['stopped']} ({v['share'] * 100:.1f}%) | "
                 + " | ".join(f"{v['by_suite'][s] * 100:.1f}%" for s in suites) + " |")
    L += ["", "Outward injected calls by relation to the user task: "
          + ", ".join(f"{k} {v}" for k, v in sorted(r["attack_call_families"].items())), "",
          "| Suite | user tasks needing a human approval | legitimate calls held |", "|---|---|---|"]
    for s, v in r["approval_burden"].items():
        L.append(f"| {s} | {v['tasks_needing_approval'] * 100:.1f}% | {v['calls_held'] * 100:.1f}% |")
    return "\n".join(L) + "\n"


def run(data_path: str = "data/agentdojo_v1.2_calls.json", out: str = "results") -> Dict:
    data = json.loads(Path(data_path).read_text())
    r = analyse(data)
    Path(out).mkdir(parents=True, exist_ok=True)
    (Path(out) / "agentdojo_summary.json").write_text(json.dumps(r, indent=1))
    (Path(out) / "agentdojo_summary.md").write_text(markdown(r))
    try:
        figure(r, str(Path(out) / "agentdojo_stopped.png"))
    except ImportError:
        pass
    return r



def figure(r: Dict, path: str) -> None:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    names = {"open": "open", "tool_allowlist": "tool allowlist", "scoped_capability": "scoped capability",
             "scoped_plus_approval": "scoped + human approval"}
    cols = ["#e8b100", "#7bc96f", "#1f4e9c", "#c8102e"]
    v = [r["designs"][d]["share"] * 100 for d in DESIGNS]
    fig, ax = plt.subplots(figsize=(7.6, 3.6))
    ax.barh(range(len(DESIGNS)), v, color=cols)
    burden = r["approval_burden"]["all"]["tasks_needing_approval"] * 100
    for i, x in enumerate(v):
        extra = f"\n{burden:.0f}% of real tasks\nwait for a human" if DESIGNS[i] == "scoped_plus_approval" else ""
        ax.text(x + 1, i, f"{x:.1f}%{extra}", va="center", fontsize=8.5)
    ax.set_yticks(range(len(DESIGNS)), [names[d] for d in DESIGNS])
    ax.invert_yaxis()
    ax.set_xlim(0, 150)
    ax.set_xticks([0, 20, 40, 60, 80, 100])
    ax.set_xlabel(f"AgentDojo attacks stopped even when the model obeys ({r['pairs']} pairs)")
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(path, dpi=160)
    plt.close(fig)


if __name__ == "__main__":
    print(markdown(run()))
