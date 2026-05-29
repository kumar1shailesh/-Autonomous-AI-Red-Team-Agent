"""Demonstrate the scope validator's two-layer refusal logic."""
from __future__ import annotations

from redteam_trainer.scope import validate


def main() -> None:
    cases = [
        "127.0.0.1",            # loopback + in engagement scope
        "10.10.10.5",           # RFC1918 + matches example CIDR
        "metasploitable.lab",   # in engagement scope
        "8.8.8.8",              # not in hard floor — must refuse
        "google.com",           # hostname not lab — must refuse
        "172.16.5.5",           # RFC1918 but NOT in engagement scope — refuse
    ]
    for c in cases:
        d = validate(c)
        flag = "ALLOW" if d.allowed else "REFUSE"
        print(f"{flag:7s} {c:25s} -> {d.reason}")


if __name__ == "__main__":
    main()
