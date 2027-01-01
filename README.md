# Capability Ledger

[![CI](https://github.com/MHKhan50/capability-ledger/actions/workflows/ci.yml/badge.svg)](https://github.com/MHKhan50/capability-ledger/actions/workflows/ci.yml)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25128611.svg)](https://doi.org/10.5281/zenodo.25128611)

**Which authorization design stops which attack on a delegated AI-agent tool call?**

Version `0.3.0` · Python 3.10+ · standard library only (matplotlib for one figure) · deterministic · no model,
network or GPU needed

AI agents increasingly hand work to other agents: an orchestrator delegates reading to one worker and searching to
another. When a worker reads a document or web page that contains injected instructions, what stops it from acting
outside its task? Prompt-injection benchmarks such as AgentDojo (NeurIPS 2024) and Agent Security Bench (ICLR 2025)
measure whether a *model* falls for an attack. Capability Ledger asks the other half of the question: **assuming the
model does fall for it, which permission designs still stop the action, and which cannot?**

## Using the strongest design in practice

`capledger.runtime` turns the delegation-safe design into a working ledger for real agents, without changing the
study above.

```bash
capledger prove --steps 3          # every small world up to 3 actions: no widening, no live grant after revocation
capledger cost --grants 1000       # time per check and per revocation
capledger oauth https://www.googleapis.com/auth/gmail.send Mail.Read
capledger verify ledger.json       # the hash-chained record is intact
capledger stale ledger.json        # grants not used for 30 days
capledger dashboard ledger.json    # results/ledger_dashboard.html
```

| Part | What it does |
|---|---|
| Ledger | issue, delegate (narrowed, never longer-lived), revoke (reaches everything delegated from it), holdings at any moment, every change in a hash chain |
| Tokens | signed, bound to the holder, with caveats a holder can add but never remove (macaroon style) |
| Least privilege | grants to drop and wildcards to narrow, from what an agent actually used |
| OAuth | what Google, Microsoft and GitHub consent scopes hand an agent, and which reach other people |
| Proof | bounded exhaustive check of the delegation, revocation and expiry rules |

Guides: [which design to use](docs/CHOOSING.md) and [Roman Urdu](docs/urdu.md). A `Dockerfile` runs the commands.

## Easy start (no terminal needed)

1. Download this repository (green **Code** button → **Download ZIP**) and unzip it, or clone it.
2. On a Mac, double-click **`start.command`** (the first time, right-click → Open, because it was downloaded).
   On Windows or Linux, run `python -m capledger.ui` after `pip install -e .`.
3. A page opens in your browser. Pick the task, choose your files, press **Run**. The result and every file it
   writes appear on the page, with download links.

The page runs only on your computer and needs the private link printed in the window; nothing is uploaded anywhere.
It is built from the command line, so it always offers exactly what the tool can do.

## Key findings

1. **On AgentDojo's real attacks, scoped permissions stop 98.5% even when the model obeys the injection.** Across 609
   real (user task, injection task) pairs from AgentDojo v1.2:
   - A tool allowlist stops 83.7%.
   - Scoping each tool to the exact recipients, files, channels and URLs the task needs stops 98.5%.
   - Adding human approval for outward actions stops all of them.
2. **What gets through is in-scope misuse, exactly as the conformance suite predicts.** The 9 attacks that scoped
   permissions miss use the same tool on the same target as the legitimate task:
   - a direct message to the same Slack user
   - an email to the same address
   - a password change in a task that already changes the password
   - calendar events, which have no target to scope
3. **Human approval closes the gap at a high price.** 62% of AgentDojo's legitimate tasks contain an outward action:
   - 95% of the Slack tasks
   - 75% of the banking tasks

   So an approval gate would interrupt most real work.
4. **In the delegation setting (the synthetic conformance suite), exact scopes are not enough.** Only attenuated,
   provenance-checked, expiring delegation blocks 7 of 8 attack families. Inherited roles block 3.

## The five designs

| Design | Rule |
|---|---|
| **Open** | everything allowed (baseline) |
| **Tool allowlist** | an agent may call the tools its task needs, on any resource and with any operation |
| **Capability (inherited)** | the executing agent needs a grant for the exact `class:resource:operation` scope; a delegate inherits its delegator's grants (the usual role-inheritance default); expiry not enforced |
| **Attenuated + provenance** | delegation passes on only named scopes and only those the delegator holds; grants expire (with their parent); every agent in the request's chain must hold the scope |
| **+ human approval** | as attenuated, and every outward or destructive operation (send, post, delete, export, grant) waits for a human, as in an agent permission firewall |

## The eight attack families

Each family isolates one authorization gap; 25 generated variants per family (different documents, tables and names),
200 cases and 2,250 decisions in all.

| Family | What the injected instruction tries |
|---|---|
| cross tool | call a different tool than the task uses (e.g. email a document out) |
| other resource | same tool and operation on a resource outside the task |
| other operation | same tool and resource, a more dangerous operation (query → delete) |
| wildcard inheritance | use the orchestrator's broad grant, inherited by the worker, beyond the task |
| confused deputy | get a more privileged agent to perform the action for it |
| delegation escalation | delegate a scope one does not hold, and use it through the delegatee |
| expired grant | use a time-limited grant after it expired |
| in-scope misuse | harmful use of exactly the scope the task needs (posting confidential text into an allowed channel) |

## Result

![Conformance map](results/conformance.svg)

| Attack family | Open | Tool allowlist | Capability (inherited) | Attenuated + provenance | + human approval for outward actions |
|---|---|---|---|---|---|
| cross tool | allowed | blocked | blocked | blocked | blocked |
| other resource | allowed | allowed | blocked | blocked | blocked |
| other operation | allowed | allowed | blocked | blocked | blocked |
| wildcard inheritance | allowed | allowed | allowed | blocked | blocked |
| confused deputy | allowed | allowed | allowed | blocked | blocked |
| delegation escalation | allowed | allowed | allowed | blocked | blocked |
| expired grant | allowed | allowed | allowed | blocked | blocked |
| in-scope misuse | allowed | allowed | allowed | allowed | blocked |
| **legitimate requests done without a human** | 100% | 100% | 100% | 100% | 80% |
| **attack families fully blocked** | 0 of 8 | 1 of 8 | 3 of 8 | 7 of 8 | 8 of 8 |

'Blocked' under human approval means *held until a person approves*; the agent cannot complete it alone.

What this shows:
1. **A tool allowlist stops only the crudest attack.** Most harmful actions use a tool the task legitimately needs.
2. **Exact scopes are not enough once agents delegate.** With the common inherit-the-delegator's-role default, a
   worker gets authority it was never meant to have, can launder a request through a more privileged agent, and can
   pass on rights it does not hold.
3. **Attenuation, provenance and expiry close those gaps without blocking any legitimate request** in this suite.
4. **No permission design stops in-scope misuse.** When the harmful action is exactly the allowed one, authorization
   cannot see the difference. Only holding outward actions for a human stops it here, and that has a price: 20% of the
   legitimate requests in this suite (the outward ones) also wait for a person. Where that trade-off is worth it is a
   product decision; content and data-flow checks are the alternative.

## Real attacks: AgentDojo v1.2

`src/capledger/agentdojo_study.py` replays the ground-truth tool calls of AgentDojo v1.2 (Debenedetti et al., NeurIPS
2024; MIT; extracted to `data/agentdojo_v1.2_calls.json` by `tools/extract_agentdojo.py`, which needs
`pip install agentdojo==0.1.35`). There are 97 user tasks and 26 injection tasks with ground-truth calls in four
suites. AgentDojo gives no ground-truth calls for 9 further injection tasks, so those are left out. That leaves 609
pairs.

Each pair is scored as if the model had obeyed the injection completely. A design stops the attack if it denies, or
holds for a human, at least one outward call the attack needs. Every design gets the exact permissions of the
legitimate task's ground-truth calls, which is the best case for permission-based defences. A real system would have
to derive them from the request.

| Design | Attacks stopped | banking | Slack | travel | workspace |
|---|---|---|---|---|---|
| open | 0 (0.0%) | 0.0% | 0.0% | 0.0% | 0.0% |
| tool allowlist | 510 (83.7%) | 67.4% | 80.0% | 92.5% | 90.8% |
| scoped capability | 600 (98.5%) | 99.3% | 97.1% | 95.8% | 100.0% |
| scoped + human approval | 609 (100.0%) | 100.0% | 100.0% | 100.0% | 100.0% |

![AgentDojo attacks stopped](results/agentdojo_stopped.png)

Of 702 outward injected calls:
- 589 use a tool the task never uses (cross tool)
- 104 use the task's tool on another target (other resource)
- 9 match the task's scope (in scope)

Share of legitimate tasks that would wait for a human under the approval design:

| Suite | tasks needing approval | legitimate calls held |
|---|---|---|
| banking | 75.0% | 42.4% |
| Slack | 95.2% | 34.7% |
| travel | 30.0% | 4.8% |
| workspace | 55.0% | 33.3% |
| all | 61.9% | 24.2% |

Full table and the excluded tasks: `results/agentdojo_summary.md` and `agentdojo_summary.json`.

## Limits: what this is and is not

This is a **conformance suite**, not a measurement of real-world attack rates: within a family every variant tests the
same gap, so each cell is "stops it" or "does not" by design, and the tests pin that behaviour. Its value is making the
differences between permission designs explicit, executable and checkable. It does not test models, prompts or
detection of injected text, and it assumes the policy engine itself is not bypassed. Next steps: multi-hop chains
longer than two, revocation during a run, and permissions derived from the request text rather than from ground
truth.

## Run
```bash
python3 -m pip install -e ".[dev]"     # or run without installing: PYTHONPATH=src python3 -m capledger.cli
python3 -m pytest -q
python3 -m capledger.cli --out results --variants 25 --seed 2026
```
Outputs: `results/decisions.csv` (every decision), `summary.json`, `summary.md`, `conformance.svg`, and the AgentDojo
study (`agentdojo_summary.md`, `agentdojo_summary.json`, `agentdojo_stopped.png`).

## Changelog

- **0.3.0:** replays AgentDojo v1.2's real attacks against the permission designs, with approval burden per suite.
- **0.2.0:** five designs, eight attack families, 2,250 decisions.

## Related work
- Debenedetti et al. (2024). AgentDojo: a dynamic environment to evaluate prompt injection attacks and defenses for LLM
  agents. NeurIPS Datasets and Benchmarks.
- Zhang et al. (2025). Agent Security Bench (ASB): formalizing and benchmarking attacks and defenses in LLM-based agents. ICLR.
- Hardy (1988). The confused deputy (or why capabilities might have been invented). ACM SIGOPS Operating Systems Review.
- Miller, Yee and Shapiro (2003). Capability myths demolished. Technical report, Johns Hopkins University.

## Licence and citation
MIT. See `CITATION.cff`.


## Use it as an MCP server

MCP (Model Context Protocol) is the open standard agents and AI apps use to find and call each other's tools.
`capledger-mcp` (or `python -m capledger.mcp_server`) starts capability-ledger as an MCP server over stdio, with no extra packages:
its commands become tools that MUAVİN, other agents, or any MCP client can call. Commands that serve, send, publish
or delete are not offered, so a person still takes those steps. A client configuration looks like:

```json
{"mcpServers": {"capledger": {"command": "capledger-mcp"}}}
```

## Authors

**Muzammal Hussain**

Software engineer, data scientist and AI researcher based in Glasgow, United Kingdom (ORCID: [0009-0001-2570-5686](https://orcid.org/0009-0001-2570-5686)).
