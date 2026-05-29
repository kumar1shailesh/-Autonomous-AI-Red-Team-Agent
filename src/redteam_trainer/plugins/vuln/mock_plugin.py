from __future__ import annotations

from redteam_trainer.models import Finding, Service
from redteam_trainer.plugins.base import VulnPlugin
from redteam_trainer.plugins.registry import register_plugin


class MockVulnPlugin(VulnPlugin):
    """Returns no findings — useful to exercise the orchestrator's
    "nothing exploitable found" path."""

    name = "mock"

    def lookup(self, services: list[Service]) -> list[Finding]:
        return []


register_plugin("vuln", "mock", MockVulnPlugin)
