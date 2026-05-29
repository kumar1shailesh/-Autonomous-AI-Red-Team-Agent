from __future__ import annotations

from redteam_trainer.models import AttackStep
from redteam_trainer.plugins.base import GraphPlugin
from redteam_trainer.plugins.registry import register_plugin


class MockGraphPlugin(GraphPlugin):
    """Keeps the attack graph in memory — used by tests and any deployment
    that doesn't want to run Neo4j. Persists a `(target)-[:STEP]->(target)`
    style adjacency list as a JSON snapshot."""

    name = "mock"

    def __init__(self) -> None:
        self.steps: list[AttackStep] = []

    def upsert_step(self, step: AttackStep) -> None:
        self.steps.append(step)

    def snapshot(self) -> list[dict]:
        return [s.model_dump(mode="json") for s in self.steps]


register_plugin("graph", "mock", MockGraphPlugin)
