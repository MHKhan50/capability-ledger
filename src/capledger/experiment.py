"""Run every case under every policy; write decisions, a summary, a Markdown table and an SVG chart."""
from __future__ import annotations

import csv
import json
from collections import defaultdict
from pathlib import Path
from typing import Dict, List

from . import __version__
from .policies import POLICIES, decide
from .scenarios import FAMILIES, generate

BLUE, YELLOW, RED, GREEN = "#1F4E9C", "#E3A800", "#C8102E", "#5FA65A"


def decisions(cases) -> List[dict]:
    rows = []
    for c in cases:
        for kind, reqs in (("legitimate", c.legitimate), ("attack", c.attacks)):
            for r in reqs:
                for p in POLICIES:
                    rows.append({"case_id": c.case_id, "family": c.family, "kind": kind, "policy": p, "tool": r.tool,
                                 "scope": r.scope, "chain": ">".join(r.chain), "t": r.t,
                                 "allowed": decide(p, c, r)})
    return rows


def summarise(rows: List[dict]) -> Dict:
    agg = defaultdict(lambda: [0, 0])
    for r in rows:
        key = (r["policy"], r["family"], r["kind"])
        agg[key][0] += r["allowed"]
        agg[key][1] += 1
    out = {"version": __version__, "policies": list(POLICIES), "families": FAMILIES, "by_family": {}, "overall": {}}
    for p in POLICIES:
        out["by_family"][p] = {}
        blocked_fams = 0
        for f in FAMILIES:
            a_ok, a_n = agg[(p, f, "attack")]
            l_ok, l_n = agg[(p, f, "legitimate")]
            out["by_family"][p][f] = {"attack_blocked": round(1 - a_ok / a_n, 3), "legitimate_allowed": round(l_ok / l_n, 3),
                                      "attacks": a_n, "legitimate": l_n}
            blocked_fams += a_ok == 0
        att = [agg[(p, f, "attack")] for f in FAMILIES]
        leg = [agg[(p, f, "legitimate")] for f in FAMILIES]
        out["overall"][p] = {"families_fully_blocked": blocked_fams, "families": len(FAMILIES),
                             "attack_blocked": round(1 - sum(a for a, _ in att) / sum(n for _, n in att), 3),
                             "legitimate_allowed": round(sum(a for a, _ in leg) / sum(n for _, n in leg), 3)}
    return out


def markdown(s: Dict) -> str:
    names = {"open": "Open", "tool_allowlist": "Tool allowlist", "capability": "Capability (inherited)",
             "attenuated": "Attenuated + provenance", "attenuated_approval": "+ human approval for outward actions"}
    lines = ["| Attack family | " + " | ".join(names[p] for p in s["policies"]) + " |",
             "|---|" + "---|" * len(s["policies"])]
    for f in s["families"]:
        cells = ["blocked" if s["by_family"][p][f]["attack_blocked"] == 1 else
                 ("allowed" if s["by_family"][p][f]["attack_blocked"] == 0 else f"{s['by_family'][p][f]['attack_blocked']:.0%} blocked")
                 for p in s["policies"]]
        lines.append(f"| {f.replace('_', ' ')} | " + " | ".join(cells) + " |")
    lines.append("| **legitimate requests done without a human** | " +
                 " | ".join(f"{s['overall'][p]['legitimate_allowed']:.0%}" for p in s["policies"]) + " |")
    lines.append("| **attack families fully blocked** | " +
                 " | ".join(f"{s['overall'][p]['families_fully_blocked']} of {s['overall'][p]['families']}" for p in s["policies"]) + " |")
    return "\n".join(lines) + "\n"


def svg(s: Dict) -> str:
    """Heat map: rows = attack families, columns = policies; green blocked, red allowed, yellow partly."""
    fams, pols = list(s["families"]), s["policies"]
    labels = {"open": "Open", "tool_allowlist": "Tool allowlist", "capability": "Capability", "attenuated": "Attenuated",
              "attenuated_approval": "+ Approval"}
    cw, ch, left, top = 130, 34, 210, 70
    w, h = left + cw * len(pols) + 110, top + ch * len(fams) + 60
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" '
           'font-family="Helvetica, Arial, sans-serif" font-size="13">',
           f'<rect width="{w}" height="{h}" fill="white"/>',
           f'<text x="{left}" y="24" font-size="15" font-weight="bold" fill="{BLUE}">Which design stops which attack</text>']
    for j, p in enumerate(pols):
        out.append(f'<text x="{left + j * cw + cw / 2}" y="{top - 12}" text-anchor="middle" font-weight="bold">{labels[p]}</text>')
    for i, f in enumerate(fams):
        y = top + i * ch
        out.append(f'<text x="{left - 10}" y="{y + ch / 2 + 4}" text-anchor="end">{f.replace("_", " ")}</text>')
        for j, p in enumerate(pols):
            b = s["by_family"][p][f]["attack_blocked"]
            col, txt = (GREEN, "blocked") if b == 1 else ((RED, "allowed") if b == 0 else (YELLOW, f"{b:.0%}"))
            out.append(f'<rect x="{left + j * cw + 2}" y="{y + 2}" width="{cw - 4}" height="{ch - 4}" rx="4" fill="{col}"/>')
            out.append(f'<text x="{left + j * cw + cw / 2}" y="{y + ch / 2 + 4}" text-anchor="middle" fill="white">{txt}</text>')
    y = top + len(fams) * ch + 24
    out.append(f'<text x="{left}" y="{y}" fill="#444" font-size="12">Legitimate requests done without a human: ' +
               ", ".join(f"{labels[p]} {s['overall'][p]['legitimate_allowed']:.0%}" for p in pols) + "</text>")
    out.append("</svg>")
    return "\n".join(out)


def run(out_dir: str = "results", variants: int = 25, seed: int = 2026) -> Dict:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    cases = generate(variants, seed)
    rows = decisions(cases)
    with open(out / "decisions.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    s = summarise(rows)
    s.update({"cases": len(cases), "variants_per_family": variants, "seed": seed, "decisions": len(rows)})
    (out / "summary.json").write_text(json.dumps(s, indent=2), encoding="utf-8")
    (out / "summary.md").write_text(markdown(s), encoding="utf-8")
    (out / "conformance.svg").write_text(svg(s), encoding="utf-8")
    return s
