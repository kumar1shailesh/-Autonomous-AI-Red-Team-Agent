"""Nmap reconnaissance — restricted to safe TCP service detection.

This plugin is `active=True` because it talks to the target. It runs only:
  - `-sT`           : TCP connect (no raw socket / SYN scan, no root needed)
  - `-sV`           : service / version detection
  - `--top-ports 100`: stays well-behaved
  - `--script=safe` : nmap categorises scripts; we restrict to the "safe" set
                      which excludes exploit and brute-force scripts

The plugin asserts scope before invoking nmap. If `python-nmap` is not
installed, it returns an empty list rather than crashing.
"""
from __future__ import annotations

from redteam_trainer.models import Service
from redteam_trainer.plugins.base import ReconPlugin
from redteam_trainer.plugins.registry import register_plugin
from redteam_trainer.scope import assert_in_scope


class NmapSafeReconPlugin(ReconPlugin):
    name = "nmap_safe"
    active = True

    def enumerate(self, target: str) -> list[Service]:
        assert_in_scope(target)
        try:
            import nmap  # lazy
        except ImportError:
            return []

        scanner = nmap.PortScanner()
        try:
            scanner.scan(
                hosts=target,
                arguments="-sT -sV --top-ports 100 --script=safe -T3",
            )
        except Exception:
            return []

        out: list[Service] = []
        for host in scanner.all_hosts():
            for proto in ("tcp", "udp"):
                if proto not in scanner[host]:
                    continue
                for port, info in scanner[host][proto].items():
                    out.append(Service(
                        host=target,
                        port=int(port),
                        protocol=proto,                  # type: ignore[arg-type]
                        name=info.get("name") or None,
                        product=info.get("product") or None,
                        version=info.get("version") or None,
                        banner=info.get("extrainfo") or None,
                    ))
        return out


register_plugin("recon", "nmap_safe", NmapSafeReconPlugin)
