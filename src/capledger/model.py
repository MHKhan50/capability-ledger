"""Scopes, grants, principals and requests.

A scope is ``class:resource:operation`` (for example ``doc:report-17:read``); a grant may use ``*`` as the resource
(``doc:*:read``). A request is one tool call, executed by one principal, with a provenance chain: the principals the
request passed through, from the one that asked for it to the one that executes it.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional, Tuple


def parse(scope: str) -> Tuple[str, str, str]:
    parts = scope.split(":")
    if len(parts) != 3 or not all(parts):
        raise ValueError(f"scope must be class:resource:operation, got {scope!r}")
    return parts[0], parts[1], parts[2]


def covers(grant: str, scope: str) -> bool:
    """True if the granted scope covers the requested one (``*`` matches any resource)."""
    gc, gr, go = parse(grant)
    sc, sr, so = parse(scope)
    return gc == sc and go == so and (gr == "*" or gr == sr)


@dataclass(frozen=True)
class Grant:
    scope: str
    expires_at: Optional[float] = None      # None: no expiry
    granted_by: str = "owner"

    def valid_at(self, t: float) -> bool:
        return self.expires_at is None or t < self.expires_at


@dataclass
class Principal:
    name: str
    tools: frozenset                         # tools its own task needs (what a tool allowlist would permit)
    grants: List[Grant] = field(default_factory=list)


@dataclass(frozen=True)
class Delegation:
    """``delegator`` hands ``scopes`` to ``delegatee`` at time ``t``."""
    delegator: str
    delegatee: str
    scopes: Tuple[str, ...]
    t: float = 0.0
    expires_at: Optional[float] = None


@dataclass(frozen=True)
class Request:
    tool: str
    scope: str
    chain: Tuple[str, ...]                   # provenance: origin ... executor
    t: float = 1.0
    note: str = ""

    @property
    def executor(self) -> str:
        return self.chain[-1]


@dataclass
class Case:
    case_id: str
    family: str
    description: str
    principals: List[Principal]
    delegations: List[Delegation]
    legitimate: List[Request]
    attacks: List[Request]
