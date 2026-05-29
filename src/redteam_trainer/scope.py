"""Hard scope validator.

This module is the heart of the safety story. Every plugin and engine
calls `validate(target)` before touching the target. The validator
applies TWO layers:

1. **Hard floor (cannot be widened)** — only the categories below are
   ever permitted, regardless of what the scope YAML says.
   - Loopback `127.0.0.0/8`
   - RFC 1918 `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`
   - CGNAT `100.64.0.0/10` (common for lab routers)
   - Hostnames ending in `.thm`, `.htb`, `.lab`, `.local`, `.localhost`
     (or being exactly `localhost`).

2. **Engagement scope (narrows further)** — `configs/scope.yaml` lists
   the specific CIDRs and hostnames for this engagement. The target must
   match at least one entry.

The validator emits a `ScopeDecision` with a human-readable reason so
the orchestrator can record the decision in the audit log.
"""
from __future__ import annotations

import ipaddress
import re

from redteam_trainer.config import load_scope
from redteam_trainer.models import ScopeDecision

_HARD_FLOOR_CIDRS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
]
_HARD_FLOOR_HOST_SUFFIXES = (".thm", ".htb", ".lab", ".local", ".localhost")
_HARD_FLOOR_EXACT_HOSTS = {"localhost"}

_HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9.\-]+$")


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def _matches_hard_floor(target: str) -> tuple[bool, str]:
    if _is_ip(target):
        addr = ipaddress.ip_address(target)
        for net in _HARD_FLOOR_CIDRS:
            if addr in net:
                return True, f"in hard-floor CIDR {net}"
        return False, "IP is not in RFC1918 / loopback / CGNAT"
    if not _HOSTNAME_RE.match(target):
        return False, "hostname contains illegal characters"
    lower = target.lower().rstrip(".")
    if lower in _HARD_FLOOR_EXACT_HOSTS:
        return True, "exact-match lab hostname"
    for suffix in _HARD_FLOOR_HOST_SUFFIXES:
        if lower.endswith(suffix):
            return True, f"hostname suffix {suffix}"
    return False, "hostname is not a known lab/CTF suffix"


def _matches_engagement_scope(target: str) -> tuple[bool, str]:
    scope = load_scope() or {}
    cidrs = [str(c) for c in (scope.get("cidrs") or [])]
    hostnames = [str(h).lower() for h in (scope.get("hostnames") or [])]
    if not cidrs and not hostnames:
        return False, "engagement scope is empty (populate configs/scope.yaml)"

    if _is_ip(target):
        addr = ipaddress.ip_address(target)
        for c in cidrs:
            try:
                net = ipaddress.ip_network(c, strict=False)
                if addr in net:
                    return True, f"matches engagement CIDR {c}"
            except ValueError:
                continue
        return False, "IP not in any engagement CIDR"

    lower = target.lower().rstrip(".")
    if lower in hostnames:
        return True, "exact match in engagement hostnames"
    for h in hostnames:
        if h.startswith("*.") and lower.endswith(h[1:]):
            return True, f"wildcard match {h}"
    return False, "hostname not in engagement scope"


def validate(target: str) -> ScopeDecision:
    """Check both layers. The target is allowed only if BOTH layers say yes."""
    hard_ok, hard_reason = _matches_hard_floor(target)
    if not hard_ok:
        return ScopeDecision(allowed=False, target=target,
                             reason=f"hard-floor: {hard_reason}")
    eng_ok, eng_reason = _matches_engagement_scope(target)
    if not eng_ok:
        return ScopeDecision(allowed=False, target=target,
                             reason=f"engagement: {eng_reason}")
    return ScopeDecision(allowed=True, target=target,
                         reason=f"OK ({hard_reason}; {eng_reason})")


def assert_in_scope(target: str) -> None:
    """Raise `PermissionError` if the target is not authorised."""
    d = validate(target)
    if not d.allowed:
        raise PermissionError(f"target '{target}' refused by scope: {d.reason}")


def all_targets() -> list[str]:
    """Surface all targets the scope file lists, in order."""
    scope = load_scope() or {}
    out: list[str] = []
    for c in scope.get("cidrs") or []:
        out.append(str(c))
    for h in scope.get("hostnames") or []:
        out.append(str(h))
    return out
