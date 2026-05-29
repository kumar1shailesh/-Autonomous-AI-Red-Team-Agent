"""Passive DNS lookup against a free public resolver.

This is a teaching plugin — it does not enumerate services on the target,
it only resolves the hostname into the IP(s) it currently points at, which
is the same lookup any browser does. It also asserts scope before making
the query so even DNS resolution can't be aimed at a public target.

Real CTF use should prefer the `mock` plugin to keep runs deterministic.
"""
from __future__ import annotations

import socket

from redteam_trainer.models import Service
from redteam_trainer.plugins.base import ReconPlugin
from redteam_trainer.plugins.registry import register_plugin
from redteam_trainer.scope import assert_in_scope


class PassiveDNSReconPlugin(ReconPlugin):
    name = "passive_dns"
    active = False        # one DNS lookup is barely "active", but we mark it passive

    def enumerate(self, target: str) -> list[Service]:
        assert_in_scope(target)
        try:
            infos = socket.getaddrinfo(target, None)
        except socket.gaierror:
            return []
        ips = sorted({info[4][0] for info in infos})
        return [
            Service(host=target, port=0, name="dns", product="resolved",
                    version=", ".join(ips), banner=ip)
            for ip in ips
        ]


register_plugin("recon", "passive_dns", PassiveDNSReconPlugin)
