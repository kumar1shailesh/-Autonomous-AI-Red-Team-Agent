from __future__ import annotations

from redteam_trainer.models import Finding, Service


class VulnEngine:
    """Thin wrapper around the configured vuln plugin."""

    def __init__(self, plugin) -> None:
        self.plugin = plugin

    def lookup(self, services: list[Service]) -> list[Finding]:
        return self.plugin.lookup(services)
