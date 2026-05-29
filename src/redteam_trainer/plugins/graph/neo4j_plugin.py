"""Neo4j attack-graph plugin.

Each `AttackStep` becomes a `(:Target)-[:STEP {phase, technique}]->(:Target)`
relationship in Neo4j. The plugin lazy-imports `neo4j` so the module loads
cleanly without it; without the driver or credentials, calls become
no-ops and `snapshot()` returns an empty list.

To run Neo4j locally: `docker run -p 7474:7474 -p 7687:7687 neo4j` and
set `NEO4J_URI`, `NEO4J_USER`, `NEO4J_PASSWORD` in `.env`.
"""
from __future__ import annotations

from redteam_trainer.config import load_main_config, settings
from redteam_trainer.models import AttackStep
from redteam_trainer.plugins.base import GraphPlugin
from redteam_trainer.plugins.registry import register_plugin


class Neo4jGraphPlugin(GraphPlugin):
    name = "neo4j"

    def __init__(self) -> None:
        self._driver = None
        self._database = (load_main_config().get("neo4j") or {}).get("database") or "neo4j"
        try:
            from neo4j import GraphDatabase  # lazy
        except ImportError:
            return
        if not (settings.neo4j_uri and settings.neo4j_user and settings.neo4j_password):
            return
        try:
            self._driver = GraphDatabase.driver(
                settings.neo4j_uri,
                auth=(settings.neo4j_user, settings.neo4j_password),
            )
        except Exception:
            self._driver = None

    def upsert_step(self, step: AttackStep) -> None:
        if not self._driver:
            return
        cypher = (
            "MERGE (t:Target {host: $target}) "
            "CREATE (s:Step {step_id: $step_id, phase: $phase, target: $target, "
            "             summary: $summary, technique: $technique, "
            "             simulated: $simulated, ts: $ts}) "
            "MERGE (t)-[:STEP]->(s)"
        )
        with self._driver.session(database=self._database) as session:
            session.run(
                cypher,
                target=step.target, step_id=step.step_id,
                phase=step.phase.value, summary=step.summary,
                technique=step.technique_id or "", simulated=step.simulated,
                ts=step.timestamp.isoformat(),
            )

    def snapshot(self) -> list[dict]:
        if not self._driver:
            return []
        out: list[dict] = []
        with self._driver.session(database=self._database) as session:
            records = session.run("MATCH (s:Step) RETURN s ORDER BY s.ts")
            for r in records:
                node = r["s"]
                out.append(dict(node))
        return out


register_plugin("graph", "neo4j", Neo4jGraphPlugin)
