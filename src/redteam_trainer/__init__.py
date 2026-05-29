"""CTF / lab red-team training orchestrator — LangGraph + simulated exploits.

This framework is for **authorized lab and CTF training only**. The scope
validator hard-locks targets to RFC 1918 + loopback + `*.thm` / `*.htb` /
`*.lab` / `*.local`. The exploit engine is simulation-only.
"""
from redteam_trainer.models import (
    AttackStep,
    Engagement,
    Finding,
    Target,
)

__all__ = ["AttackStep", "Engagement", "Finding", "Target"]
__version__ = "0.1.0"
__disclaimer__ = (
    "Authorized lab / CTF training only. The scope validator rejects any "
    "target outside RFC 1918, loopback, or .thm/.htb/.lab/.local. The "
    "exploit engine is simulation-only — no real exploit module is shipped."
)
