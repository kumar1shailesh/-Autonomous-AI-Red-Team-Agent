from __future__ import annotations

from redteam_trainer.models import AttackStep


class GraphEngine:
    """Thin wrapper around the configured graph plugin."""

    def __init__(self, plugin) -> None:
        self.plugin = plugin

    def upsert(self, step: AttackStep) -> None:
        self.plugin.upsert_step(step)

    def snapshot(self) -> list[dict]:
        return self.plugin.snapshot()
