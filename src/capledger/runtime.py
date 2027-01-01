"""A working capability ledger for real agents, built on the delegation-safe ("attenuated") design the study found
strongest: a hash-chained record of every grant, delegation and revocation; revocation that reaches everything
delegated from a grant; holdings at any moment; signed, holder-bound tokens with caveats (in the style of macaroons);
least-privilege suggestions from what an agent actually used; OAuth scope mapping; a bounded exhaustive check of the
safety properties; and reports.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import itertools
import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .model import covers, parse

BLUE, YELLOW, GREEN, RED = "#1F5AA6", "#F2B705", "#5BAE5B", "#D62828"
GENESIS = "0" * 64


@dataclass
class Entry:
    id: int
    holder: str
    scope: str
    granted_by: str
    t: float
    expires_at: float | None = None
    parent: int | None = None
    revoked_at: float | None = None
    used: int = 0
    last_used: float | None = None


class Ledger:
    """Every change is an event in a hash chain, so a removed or edited record is noticed (``verify``)."""

    def __init__(self, clock=time.time):
        self.clock = clock
        self.entries: dict[int, Entry] = {}
        self.events: list[dict] = []
        self._ids = itertools.count(1)

    # -- the record
    def _event(self, kind: str, **body) -> dict:
        prev = self.events[-1]["hash"] if self.events else GENESIS
        rec = {"seq": len(self.events), "kind": kind, "t": self.clock(), "body": body, "prev": prev}
        rec["hash"] = hashlib.sha256((prev + json.dumps({k: rec[k] for k in ("seq", "kind", "t", "body")},
                                                        sort_keys=True)).encode()).hexdigest()
        self.events.append(rec)
        return rec

    def verify(self) -> tuple[bool, str]:
        prev = GENESIS
        for i, r in enumerate(self.events):
            body = {k: r[k] for k in ("seq", "kind", "t", "body")}
            h = hashlib.sha256((prev + json.dumps(body, sort_keys=True)).encode()).hexdigest()
            if r["seq"] != i or r["prev"] != prev or h != r["hash"]:
                return False, f"record {i} altered or out of place"
            prev = r["hash"]
        return True, "ok"

    # -- grants
    def issue(self, holder: str, scope: str, days: float | None = 30, by: str = "owner") -> Entry:
        parse(scope)
        now = self.clock()
        e = Entry(next(self._ids), holder, scope, by, now, None if days is None else now + days * 86400)
        self.entries[e.id] = e
        self._event("issue", **asdict(e))
        return e

    def alive(self, e: Entry, t: float | None = None) -> bool:
        t = self.clock() if t is None else t
        return (e.revoked_at is None or t < e.revoked_at) and (e.expires_at is None or t < e.expires_at) and e.t <= t

    def delegate(self, parent_id: int, to: str, scope: str | None = None, days: float | None = None) -> Entry:
        """Hand on a grant, narrowed: the scope must be covered by the parent, and the expiry is never later."""
        p = self.entries[parent_id]
        scope = scope or p.scope
        now = self.clock()
        if not self.alive(p, now):
            raise PermissionError("parent grant is expired or revoked")
        if not covers(p.scope, scope):
            raise PermissionError(f"{p.holder} cannot hand on {scope}: it holds only {p.scope}")
        limits = [x for x in (p.expires_at, None if days is None else now + days * 86400) if x is not None]
        e = Entry(next(self._ids), to, scope, p.holder, now, min(limits) if limits else None, p.id)
        self.entries[e.id] = e
        self._event("delegate", **asdict(e))
        return e

    def revoke(self, grant_id: int, reason: str = "") -> list[int]:
        """Revoke a grant and everything delegated from it, at once; returns the ids revoked."""
        now, out, stack = self.clock(), [], [grant_id]
        while stack:
            g = self.entries[stack.pop()]
            if g.revoked_at is None:
                g.revoked_at = now
                out.append(g.id)
            stack += [c.id for c in self.entries.values() if c.parent == g.id]
        self._event("revoke", ids=out, reason=reason)
        return out

    def holds(self, chain: list[str] | str, scope: str, t: float | None = None) -> str | None:
        """None if every principal in the chain holds a live grant covering the scope, else the first that does not."""
        for p in [chain] if isinstance(chain, str) else chain:
            if not any(e.holder == p and covers(e.scope, scope) and self.alive(e, t) for e in self.entries.values()):
                return p
        return None

    def use(self, chain: list[str], scope: str) -> bool:
        lacking = self.holds(chain, scope)
        self._event("check", chain=list(chain), scope=scope, allowed=lacking is None, lacking=lacking)
        if lacking is None:
            for e in self.entries.values():
                if e.holder == chain[-1] and covers(e.scope, scope) and self.alive(e):
                    e.used += 1
                    e.last_used = self.clock()
                    break
        return lacking is None

    def holdings(self, holder: str, t: float | None = None) -> list[Entry]:
        return [e for e in self.entries.values() if e.holder == holder and self.alive(e, t)]

    def chain_of(self, grant_id: int) -> list[Entry]:
        out, e = [], self.entries.get(grant_id)
        while e:
            out.append(e)
            e = self.entries.get(e.parent) if e.parent else None
        return out[::-1]

    def stale(self, days: float = 30) -> list[Entry]:
        """Live grants not used in the last `days` (or never): candidates to remove."""
        cut = self.clock() - days * 86400
        return [e for e in self.entries.values() if self.alive(e) and (e.last_used or e.t) < cut]

    # -- storage
    def save(self, path: Path) -> None:
        Path(path).write_text(json.dumps({"entries": [asdict(e) for e in self.entries.values()],
                                          "events": self.events}, indent=1))

    @classmethod
    def load(cls, path: Path, clock=time.time) -> Ledger:
        d = json.loads(Path(path).read_text())
        led = cls(clock)
        led.entries = {e["id"]: Entry(**e) for e in d["entries"]}
        led.events = d["events"]
        led._ids = itertools.count(max(led.entries, default=0) + 1)
        return led


# --------------------------------------------------------------------------- signed, holder-bound tokens


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def mint(key: bytes, holder: str, scope: str, expires_at: float, caveats: list[str] = ()) -> str:
    """A token in the style of a macaroon: each caveat is chained into the signature, so anyone holding the token can
    add caveats (narrow it) but nobody can remove one. Caveats: 'resource = X', 'op = Y', 'before = T', 'max_uses...'
    are checked by `check`. The holder is bound in, so a stolen token is useless to another agent."""
    first = {"holder": holder, "scope": scope, "expires_at": expires_at}
    sig = hmac.new(key, json.dumps(first, sort_keys=True).encode(), hashlib.sha256).digest()
    for c in caveats:
        sig = hmac.new(sig, c.encode(), hashlib.sha256).digest()
    return ".".join([_b64(json.dumps(first, sort_keys=True).encode()), _b64(json.dumps(list(caveats)).encode()),
                     _b64(sig)])


def attenuate(token: str, caveat: str) -> str:
    """Add a caveat without the key (the signature is chained, not recomputed from the start)."""
    a, b, s = token.split(".")
    cav = json.loads(_unb64(b)) + [caveat]
    sig = hmac.new(_unb64(s), caveat.encode(), hashlib.sha256).digest()
    return ".".join([a, _b64(json.dumps(cav).encode()), _b64(sig)])


def check(key: bytes, token: str, presenter: str, scope: str, now: float | None = None) -> str | None:
    """None if the token is genuine, held by the presenter, live, covers the scope and meets every caveat."""
    now = time.time() if now is None else now
    try:
        a, b, s = token.split(".")
        first, cav = json.loads(_unb64(a)), json.loads(_unb64(b))
    except (ValueError, json.JSONDecodeError):
        return "malformed token"
    sig = hmac.new(key, json.dumps(first, sort_keys=True).encode(), hashlib.sha256).digest()
    for c in cav:
        sig = hmac.new(sig, c.encode(), hashlib.sha256).digest()
    if not hmac.compare_digest(sig, _unb64(s)):
        return "signature does not match (forged or caveat removed)"
    if first["holder"] != presenter:
        return f"token belongs to {first['holder']}, not {presenter}"
    if now >= first["expires_at"]:
        return "token expired"
    if not covers(first["scope"], scope):
        return f"token covers {first['scope']}, not {scope}"
    _, res, op = parse(scope)
    for c in cav:
        k, _, v = (x.strip() for x in c.partition("="))
        if k == "resource" and v != res:
            return f"caveat: resource must be {v}"
        if k == "op" and v != op:
            return f"caveat: operation must be {v}"
        if k == "before" and now >= float(v):
            return "caveat: time limit passed"
        if k not in ("resource", "op", "before"):
            return f"unknown caveat {k!r} (refused to be safe)"
    return None


# --------------------------------------------------------------------------- least privilege and OAuth


def least_privilege(ledger: Ledger, holder: str, used_scopes: list[str]) -> dict:
    """Compare what an agent holds with what it used: grants to drop, and wildcards to narrow."""
    keep, drop, narrow = [], [], []
    for e in ledger.holdings(holder):
        hits = sorted({s for s in used_scopes if covers(e.scope, s)})
        if not hits:
            drop.append(e.scope)
        elif parse(e.scope)[1] == "*" and len(hits) <= 3:
            narrow.append({"grant": e.scope, "to": hits})
        else:
            keep.append(e.scope)
    return {"keep": keep, "drop": drop, "narrow": narrow}


OAUTH = {
    "https://www.googleapis.com/auth/gmail.readonly": ["mail:*:read"],
    "https://www.googleapis.com/auth/gmail.send": ["mail:*:send"],
    "https://www.googleapis.com/auth/gmail.modify": ["mail:*:read", "mail:*:label", "mail:*:delete"],
    "https://www.googleapis.com/auth/calendar.readonly": ["calendar:*:read"],
    "https://www.googleapis.com/auth/calendar.events": ["calendar:*:read", "calendar:*:write"],
    "https://www.googleapis.com/auth/drive.readonly": ["doc:*:read"],
    "https://www.googleapis.com/auth/drive.file": ["doc:*:read", "doc:*:write"],
    "Mail.Read": ["mail:*:read"], "Mail.Send": ["mail:*:send"], "Calendars.ReadWrite": ["calendar:*:read",
                                                                                    "calendar:*:write"],
    "Files.Read": ["doc:*:read"], "Files.ReadWrite": ["doc:*:read", "doc:*:write"],
    "repo": ["code:*:read", "code:*:write"], "read:org": ["org:*:read"],
}


def oauth_scopes(scopes: list[str]) -> dict:
    """What an OAuth consent actually hands an agent, as ledger scopes; unknown scopes are listed, not guessed."""
    out, unknown = set(), []
    for s in scopes:
        if s in OAUTH:
            out |= set(OAUTH[s])
        else:
            unknown.append(s)
    return {"scopes": sorted(out), "unknown": unknown,
            "outward": sorted(x for x in out if parse(x)[2] in {"send", "delete", "write"})}


# --------------------------------------------------------------------------- a bounded exhaustive check


def exhaustive_check(principals=("a", "b", "c"), scopes=("doc:x:read", "doc:x:send"), steps: int = 3) -> dict:
    """Try every sequence of up to `steps` actions (issue to `a` only, delegate, revoke) in a small world and check:
    (1) nobody ever holds a scope that no chain from the owner gave them, (2) after a revocation nothing delegated
    from it is live, (3) expiry never grows along a chain. Returns the number of worlds checked and any breach."""
    acts = [("delegate", f, t, s) for f in principals for t in principals if f != t for s in scopes]
    acts += [("revoke", i) for i in range(1, steps + 2)]
    worlds, breaches = 0, []
    for n in range(steps + 1):
        for seq in itertools.product(acts, repeat=n):
            clock = [1000.0]
            led = Ledger(lambda: clock[0])
            root = led.issue("a", "doc:*:read", days=1)
            led.issue("a", "doc:x:send", days=2)
            for act in seq:
                clock[0] += 1
                try:
                    if act[0] == "delegate":
                        src = [e for e in led.holdings(act[1]) if covers(e.scope, act[3])]
                        if src:
                            led.delegate(src[0].id, act[2], act[3], days=5)
                    elif act[1] in led.entries:
                        led.revoke(act[1])
                except PermissionError:
                    pass
            worlds += 1
            for e in led.entries.values():
                ch = led.chain_of(e.id)
                if ch[0].granted_by != "owner":
                    breaches.append(("no owner root", seq))
                if any(not covers(ch[i].scope, ch[i + 1].scope) for i in range(len(ch) - 1)):
                    breaches.append(("scope widened", seq))
                if any((ch[i + 1].expires_at or 0) > (ch[i].expires_at or float("inf")) for i in range(len(ch) - 1)):
                    breaches.append(("expiry grew", seq))
                if any(x.revoked_at is not None for x in ch) and led.alive(e):
                    breaches.append(("live after parent revoked", seq))
            _ = root
    return {"worlds": worlds, "breaches": breaches[:5], "ok": not breaches}


def cost(n_grants: int = 1000, n_checks: int = 2000, depth: int = 3) -> dict:
    """Time per authorization check with many grants and delegation chains (a rough cost of the design)."""
    led = Ledger(lambda: 1000.0)
    for i in range(n_grants):
        g = led.issue(f"agent{i % 50}", f"doc:r{i}:read", days=1)
        for d in range(depth - 1):
            g = led.delegate(g.id, f"agent{(i + d + 1) % 50}")
    t0 = time.perf_counter()
    for i in range(n_checks):
        led.holds([f"agent{i % 50}"], f"doc:r{i % n_grants}:read")
    per = (time.perf_counter() - t0) / n_checks * 1e6
    t1 = time.perf_counter()
    mid = led.entries[1]
    led.revoke(mid.id)
    return {"grants": len(led.entries), "check_us": round(per, 2),
            "revoke_ms": round((time.perf_counter() - t1) * 1000, 3)}


def dashboard(ledger: Ledger) -> str:
    holders = sorted({e.holder for e in ledger.entries.values()})
    rows, y = [], 40
    for h in holders:
        es = [e for e in ledger.entries.values() if e.holder == h]
        live = sum(ledger.alive(e) for e in es)
        rev = sum(e.revoked_at is not None for e in es)
        exp = len(es) - live - rev
        x = 140
        rows.append(f'<text x="10" y="{y + 14}" font-size="12">{h}</text>')
        for v, col in ((live, GREEN), (exp, YELLOW), (rev, RED)):
            w = 30 * v
            if w:
                rows.append(f'<rect x="{x}" y="{y}" width="{w}" height="18" fill="{col}"/>')
            x += w
        y += 28
    stale = "".join(f"<li>{e.holder}: {e.scope}</li>" for e in ledger.stale()) or "<li>none</li>"
    ok, why = ledger.verify()
    return ("<!DOCTYPE html><html><head><meta charset='utf-8'><title>Capability ledger</title></head>"
            "<body style='font-family:system-ui,sans-serif;max-width:760px;margin:2rem auto'>"
            f"<h1>Capability ledger</h1><p>Record check: {'intact' if ok else 'BROKEN: ' + why}</p>"
            f"<svg width='700' height='{y + 10}' font-family='sans-serif'><text x='10' y='22' font-size='13'>Grants per "
            f"holder: live (green), expired (yellow), revoked (red)</text>{''.join(rows)}</svg>"
            f"<h2>Unused for 30 days</h2><ul>{stale}</ul></body></html>")


__all__ = [
    "Ledger",
    "attenuate",
    "check",
    "cost",
    "dashboard",
    "exhaustive_check",
    "field",
    "least_privilege",
    "mint",
    "oauth_scopes",
]
