"""python3 -m capledger.cli [--out results] [--variants 25] [--seed 2026]"""
import argparse

from .experiment import run

TOOLS = ("prove", "cost", "oauth", "verify", "dashboard", "stale")


def tools(argv) -> int:
    import json
    from pathlib import Path

    from . import runtime

    p = argparse.ArgumentParser(prog=f"capledger {argv[0]}")
    if argv[0] == "prove":
        p.add_argument("--steps", type=int, default=3)
        a = p.parse_args(argv[1:])
        r = runtime.exhaustive_check(steps=a.steps)
        print(f"{r['worlds']} worlds checked: " + ("no breach of the safety properties" if r["ok"]
                                                   else f"BREACH {r['breaches'][0]}"))
        return 0 if r["ok"] else 1
    if argv[0] == "cost":
        p.add_argument("--grants", type=int, default=1000)
        a = p.parse_args(argv[1:])
        print(json.dumps(runtime.cost(a.grants), indent=1))
        return 0
    if argv[0] == "oauth":
        p.add_argument("scopes", nargs="+")
        a = p.parse_args(argv[1:])
        print(json.dumps(runtime.oauth_scopes(a.scopes), indent=1))
        return 0
    p.add_argument("ledger", help="ledger JSON saved by runtime.Ledger.save")
    p.add_argument("--out", default="results")
    a = p.parse_args(argv[1:])
    led = runtime.Ledger.load(Path(a.ledger))
    if argv[0] == "verify":
        ok, why = led.verify()
        print(("OK: " if ok else "TAMPERED: ") + why)
        return 0 if ok else 1
    if argv[0] == "stale":
        for e in led.stale():
            print(f"{e.holder}: {e.scope} (grant {e.id}, last used {e.last_used or 'never'})")
        return 0
    Path(a.out).mkdir(parents=True, exist_ok=True)
    (Path(a.out) / "ledger_dashboard.html").write_text(runtime.dashboard(led), encoding="utf-8")
    print(f"written to {a.out}/ledger_dashboard.html")
    return 0


def main(argv=None):
    import sys

    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] and argv[0] in TOOLS:
        raise SystemExit(tools(argv))
    p = argparse.ArgumentParser(description="Capability Ledger: authorization designs against eight attack families")
    p.add_argument("--out", default="results")
    p.add_argument("--variants", type=int, default=25, help="generated variants per attack family")
    p.add_argument("--seed", type=int, default=2026)
    p.add_argument("--agentdojo", default="data/agentdojo_v1.2_calls.json",
                   help="AgentDojo ground-truth calls (tools/extract_agentdojo.py); set to '' to skip")
    a = p.parse_args(argv)
    s = run(a.out, a.variants, a.seed)
    print(open(f"{a.out}/summary.md", encoding="utf-8").read())
    print(f"{s['cases']} cases, {s['decisions']} decisions -> {a.out}/")
    if a.agentdojo:
        from .agentdojo_study import markdown
        from .agentdojo_study import run as run_agentdojo

        print(markdown(run_agentdojo(a.agentdojo, a.out)))


if __name__ == "__main__":
    main()
