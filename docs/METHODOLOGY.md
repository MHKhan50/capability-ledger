# Methodology

**Model.** A scope is `class:resource:operation`; a grant may use `*` for the resource and may expire. A case holds
principals (each with the tools its own task needs and its grants), delegations (who hands which scopes to whom, and
when), legitimate requests and attack requests. A request records its tool, scope, time and provenance chain (the
agents it passed through, ending with the one that executes it).

**Policies** are pure functions `decide(policy, case, request) -> bool` (`src/capledger/policies.py`). They differ only in
how delegation passes authority (inherit vs attenuate), whether expiry is enforced and whether the whole provenance
chain is checked.

**Generation.** `scenarios.generate(variants, seed)` builds `variants` cases per family with `random.Random(seed)`;
variants differ in names only. Default: 25 variants, seed 2026.

**Metrics.** Per policy and family: share of attack requests blocked and of legitimate requests allowed; overall: number
of families in which every attack is blocked.

**Validity.** Each family's expected outcome follows from the policy definitions and is asserted in
`tests/test_ledger.py`; the suite checks that the implementation matches the design, it does not estimate how often
such attacks occur.
