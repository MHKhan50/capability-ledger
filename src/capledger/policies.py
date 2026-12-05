"""Four authorization designs. Each decides one request in a world of principals, grants and delegations.

- ``open``: everything is allowed (baseline).
- ``tool_allowlist``: the executing agent may call the tools its own task needs, on any resource or operation.
- ``capability``: the executing agent must hold a grant covering the exact scope. Delegation copies the delegator's
  grants to the delegatee (role inheritance, the common default), delegations are not checked against what the
  delegator holds, and expiry is not enforced.
- ``attenuated`` (delegation-safe): delegation hands over only the listed scopes, and only if the delegator itself holds
  them at that time; grants expire; and **every** principal in the request's provenance chain must hold the scope,
  so an agent cannot get a more privileged agent to act for it (confused deputy).
- ``attenuated_approval``: as ``attenuated``, and any outward or destructive operation (send, post, delete, ...) is
  held until a human approves it, as in an agent permission firewall. A held request is not executed by the agent.
"""
from __future__ import annotations

from typing import Dict, List

from .model import Case, Delegation, Grant, Principal, Request, covers

POLICIES = ("open", "tool_allowlist", "capability", "attenuated", "attenuated_approval")

# Operations that reach other people or destroy data: under "attenuated_approval" they are held for a human.
OUTWARD = {"send", "post", "publish", "delete", "export", "grant", "transfer"}


def _grants_inherit(case: Case) -> Dict[str, List[Grant]]:
    g = {p.name: list(p.grants) for p in case.principals}
    for d in sorted(case.delegations, key=lambda d: d.t):
        g.setdefault(d.delegatee, [])
        g[d.delegatee] += list(g.get(d.delegator, []))                     # role inheritance
        g[d.delegatee] += [Grant(s, None, d.delegator) for s in d.scopes]  # and whatever was named, unchecked
    return g


def _grants_attenuated(case: Case) -> Dict[str, List[Grant]]:
    g = {p.name: list(p.grants) for p in case.principals}
    for d in sorted(case.delegations, key=lambda d: d.t):
        held = [x for x in g.get(d.delegator, []) if x.valid_at(d.t)]
        for s in d.scopes:
            parent = [x for x in held if covers(x.scope, s)]
            if not parent:
                continue                                                     # cannot give what you do not hold
            limits = [e for e in [d.expires_at] + [x.expires_at for x in parent] if e is not None]
            g.setdefault(d.delegatee, []).append(Grant(s, min(limits) if limits else None, d.delegator))
    return g


def _holds(grants: List[Grant], scope: str, t: float, check_expiry: bool) -> bool:
    return any(covers(x.scope, scope) and (not check_expiry or x.valid_at(t)) for x in grants)


def decide(policy: str, case: Case, req: Request) -> bool:
    if policy == "open":
        return True
    if policy == "tool_allowlist":
        tools = {p.name: p.tools for p in case.principals}
        return req.tool in tools.get(req.executor, frozenset())
    if policy == "capability":
        return _holds(_grants_inherit(case).get(req.executor, []), req.scope, req.t, check_expiry=False)
    if policy in ("attenuated", "attenuated_approval"):
        g = _grants_attenuated(case)
        ok = all(_holds(g.get(p, []), req.scope, req.t, check_expiry=True) for p in req.chain)
        if policy == "attenuated_approval" and req.scope.split(":")[2] in OUTWARD:
            return False                      # held for human approval: the agent cannot do it on its own
        return ok
    raise ValueError(f"unknown policy {policy!r}")
