"""python3 -m capledger.cli [--out results] [--variants 25] [--seed 2026]"""
import argparse

from .experiment import run


def main(argv=None):
    p = argparse.ArgumentParser(description="Capability Ledger: authorization designs against eight attack families")
    p.add_argument("--out", default="results")
    p.add_argument("--variants", type=int, default=25, help="generated variants per attack family")
    p.add_argument("--seed", type=int, default=2026)
    a = p.parse_args(argv)
    s = run(a.out, a.variants, a.seed)
    print(open(f"{a.out}/summary.md", encoding="utf-8").read())
    print(f"{s['cases']} cases, {s['decisions']} decisions -> {a.out}/")


if __name__ == "__main__":
    main()
