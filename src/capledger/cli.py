"""python3 -m capledger.cli [--out results] [--variants 25] [--seed 2026]"""
import argparse

from .experiment import run


def main(argv=None):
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
        from .agentdojo_study import markdown, run as run_agentdojo

        print(markdown(run_agentdojo(a.agentdojo, a.out)))


if __name__ == "__main__":
    main()
