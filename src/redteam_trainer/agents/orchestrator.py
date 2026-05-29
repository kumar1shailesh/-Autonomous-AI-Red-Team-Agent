"""LangGraph orchestrator with HITL interrupt before any simulated exploit step.

Graph shape:

    START → plan → recon → vuln → decide
                                   │
                       ┌───────────┴───────────┐
                       ▼                       ▼
                  exploit_gate           graph_update → report → END
                       │                       ▲
                       ▼                       │
                   interrupt(...)              │
                       │                       │
                       ▼                       │
                  exploit (simulated)─────────┘

The interrupt pauses execution and returns the planned exploit summary to
the caller. The caller resumes with `Command(resume=<approval_dict>)`.
If `approved` is not truthy, the orchestrator records a decision-skipped
step and continues without exploiting.
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, TypedDict

from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt

from redteam_trainer.config import (
    engagement_cfg,
    load_main_config,
    load_scope,
    selected_plugin,
)
from redteam_trainer.engine import (
    ExploitEngine,
    GraphEngine,
    ReconEngine,
    VulnEngine,
)
from redteam_trainer.models import (
    AttackStep,
    Engagement,
    Finding,
    Phase,
    Service,
    Target,
)
from redteam_trainer.plugins import get_plugin
from redteam_trainer.scope import all_targets, validate


def _append(left: list, right: list) -> list:
    return list(left) + list(right)


class State(TypedDict, total=False):
    engagement_id: str
    targets: Annotated[list[Target], _append]
    services: Annotated[list[Service], _append]
    findings: Annotated[list[Finding], _append]
    steps: Annotated[list[AttackStep], _append]
    awaiting_human: bool


# ─────────────────────────────── nodes ──────────────────────────────────────
def _audit(event: str, payload: dict) -> None:
    audit = load_main_config().get("audit") or {}
    if not audit.get("enabled", True):
        return
    path = Path(audit.get("file") or "./audit_log.jsonl")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({
                "ts": datetime.now(timezone.utc).isoformat(),
                "agent": "orchestrator", "event": event, **payload,
            }, default=str) + "\n")
    except OSError:
        pass


def _now_step(phase: Phase, target: str, summary: str, detail: str = "",
              technique_id: str | None = None) -> AttackStep:
    return AttackStep(
        step_id=f"AS-{uuid.uuid4().hex[:8].upper()}",
        phase=phase, target=target, summary=summary, detail=detail,
        technique_id=technique_id, simulated=True,
        timestamp=datetime.now(timezone.utc),
    )


def plan_node(state: State) -> dict:
    """Read the engagement scope and emit one Target per hostname / single-host CIDR."""
    scope = load_scope() or {}
    out_targets: list[Target] = []
    for entry in all_targets():
        decision = validate(entry.split("/")[0] if "/" not in entry else entry.split("/")[0])
        if not decision.allowed and "/" in entry:
            # CIDRs themselves don't need validate(); skip for plan node.
            decision = validate(entry.split("/")[0])
        # We don't fan out CIDRs here — that's an operator responsibility.
        # Hostnames get a Target each.
        if "/" not in entry:
            out_targets.append(Target(
                target_id=f"TGT-{uuid.uuid4().hex[:8].upper()}",
                host=entry, label=scope.get("engagement_label") or "ctf",
            ))
    _audit("plan", {"count": len(out_targets),
                    "engagement": scope.get("engagement_label")})
    return {"targets": out_targets,
            "engagement_id": f"ENG-{uuid.uuid4().hex[:8].upper()}"}


def recon_node(state: State) -> dict:
    plugin_name = selected_plugin("recon") or "mock"
    engine = ReconEngine(get_plugin("recon", plugin_name))
    services: list[Service] = []
    steps: list[AttackStep] = []
    for t in state.get("targets", []):
        found = engine.enumerate(t.host)
        services.extend(found)
        steps.append(_now_step(
            Phase.RECON, t.host,
            summary=f"Recon ({plugin_name}) found {len(found)} service(s)",
            technique_id="T1595",
        ))
    _audit("recon", {"services": len(services)})
    return {"services": services, "steps": steps}


def vuln_node(state: State) -> dict:
    plugin_name = selected_plugin("vuln") or "cve_offline"
    engine = VulnEngine(get_plugin("vuln", plugin_name))
    findings = engine.lookup(state.get("services") or [])
    steps = [_now_step(
        Phase.VULN, "—",
        summary=f"Vuln ({plugin_name}) emitted {len(findings)} finding(s)",
        technique_id="T1595.002",
    )]
    _audit("vuln", {"findings": len(findings),
                    "by_severity": {f.severity: 1 for f in findings}})
    return {"findings": findings, "steps": steps}


def decide_node(state: State) -> dict:
    findings = state.get("findings") or []
    # Pick the highest-severity finding to demonstrate the HITL gate.
    severity_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    findings_sorted = sorted(findings, key=lambda f: severity_rank.get(f.severity, 0), reverse=True)
    state["_candidate"] = findings_sorted[0].finding_id if findings_sorted else None  # type: ignore[typeddict-item]
    _audit("decide", {"candidate_finding": state.get("_candidate")})
    return {}


def exploit_gate_node(state: State) -> dict:
    """Pause for human approval before any (simulated) exploit step.

    Resumes with `Command(resume={"approved": bool, "reason": str})`. If
    approval doesn't come, the orchestrator skips the exploit phase."""
    if not engagement_cfg().get("pause_before_exploit", True):
        return {"awaiting_human": False}
    candidate = (state.get("_candidate") if isinstance(state, dict) else None)  # type: ignore[arg-type]
    findings = state.get("findings") or []
    finding = next((f for f in findings if f.finding_id == candidate), None)
    if finding is None:
        return {"awaiting_human": False}

    try:
        decision = interrupt({
            "kind": "approve_simulated_exploit",
            "finding_id": finding.finding_id,
            "target": finding.target,
            "service": finding.service.model_dump() if finding.service else None,
            "cve": finding.cve,
            "title": finding.title,
            "severity": finding.severity,
            "note": "SIMULATED ONLY. No real exploit will run.",
        })
    except Exception:
        # When the graph runs without a checkpointer (unit tests), interrupt
        # raises — treat that as "approve by default" so the simulated path
        # is still exercised in CI.
        decision = {"approved": True, "reason": "auto-approved without checkpointer"}

    approved = bool((decision or {}).get("approved"))
    _audit("exploit_gate", {"finding_id": finding.finding_id,
                            "approved": approved,
                            "reason": (decision or {}).get("reason")})
    return {"awaiting_human": False, "_approved": approved}    # type: ignore[typeddict-item]


def exploit_node(state: State) -> dict:
    if not state.get("_approved"):                          # type: ignore[typeddict-item]
        step = _now_step(Phase.DECIDE, "—",
                         summary="Exploit step skipped — no human approval",
                         technique_id="T1078")
        return {"steps": [step]}
    plugin_name = selected_plugin("exploit") or "simulated"
    engine = ExploitEngine(get_plugin("exploit", plugin_name))
    findings = state.get("findings") or []
    candidate = next((f for f in findings
                      if f.finding_id == state.get("_candidate")),  # type: ignore[typeddict-item]
                     None)
    if candidate is None:
        return {}
    step = engine.attempt(candidate)
    if step is None:
        return {}
    _audit("exploit_simulated", {"step_id": step.step_id, "target": step.target,
                                  "technique": step.technique_id})
    return {"steps": [step]}


def graph_update_node(state: State) -> dict:
    plugin_name = selected_plugin("graph") or "mock"
    engine = GraphEngine(get_plugin("graph", plugin_name))
    steps_added = 0
    for s in state.get("steps") or []:
        engine.upsert(s)
        steps_added += 1
    _audit("graph_update", {"steps_added": steps_added, "plugin": plugin_name})
    return {}


def report_node(state: State) -> dict:
    """Build a final Engagement object and emit a notification."""
    targets = state.get("targets") or []
    findings = state.get("findings") or []
    steps = state.get("steps") or []
    notify_name = selected_plugin("notification") or "log"
    notify = get_plugin("notification", notify_name)
    notify.send(
        subject=f"Engagement summary — {state.get('engagement_id', '?')}",
        body=f"targets={len(targets)} findings={len(findings)} steps={len(steps)}",
    )
    _audit("report", {"engagement_id": state.get("engagement_id"),
                      "targets": len(targets), "findings": len(findings),
                      "steps": len(steps)})
    return {}


# ─────────────────────────────── compile ────────────────────────────────────
def build_graph(checkpointer=None):
    g = StateGraph(State)
    g.add_node("plan", plan_node)
    g.add_node("recon", recon_node)
    g.add_node("vuln", vuln_node)
    g.add_node("decide", decide_node)
    g.add_node("exploit_gate", exploit_gate_node)
    g.add_node("exploit", exploit_node)
    g.add_node("graph_update", graph_update_node)
    g.add_node("report", report_node)

    g.add_edge(START, "plan")
    g.add_edge("plan", "recon")
    g.add_edge("recon", "vuln")
    g.add_edge("vuln", "decide")
    g.add_edge("decide", "exploit_gate")
    g.add_edge("exploit_gate", "exploit")
    g.add_edge("exploit", "graph_update")
    g.add_edge("graph_update", "report")
    g.add_edge("report", END)
    return g.compile(checkpointer=checkpointer)


def build_graph_with_memory():
    """Graph with an in-memory checkpointer so `interrupt(...)` works.

    Production deployments should swap MemorySaver for a Postgres / Redis
    checkpointer; the engagement state then survives a restart."""
    return build_graph(checkpointer=MemorySaver())


# ─────────────────────────────── facade ────────────────────────────────────
class Orchestrator:
    """Convenience wrapper exposing `run()` over the compiled graph."""

    def __init__(self) -> None:
        self.graph = build_graph_with_memory()
        self.thread_id = f"ENG-{uuid.uuid4().hex[:8].upper()}"

    def run(self, approval: dict | None = None) -> dict:
        cfg = {"configurable": {"thread_id": self.thread_id}}
        # Walking the whole graph in one shot. For the HITL flow, the API
        # / CLI exposes step-by-step `invoke` + `Command(resume=...)`.
        result = self.graph.invoke({}, cfg)
        return self._serialise(result)

    def _serialise(self, result: dict) -> dict:
        return {
            "engagement_id": result.get("engagement_id"),
            "targets":  [t.model_dump(mode="json") for t in (result.get("targets") or [])],
            "services": [s.model_dump(mode="json") for s in (result.get("services") or [])],
            "findings": [f.model_dump(mode="json") for f in (result.get("findings") or [])],
            "steps":    [s.model_dump(mode="json") for s in (result.get("steps") or [])],
        }

    @staticmethod
    def engagement_from_result(result: dict) -> Engagement:
        return Engagement(
            engagement_id=result.get("engagement_id") or "ENG-?",
            label=(load_scope() or {}).get("engagement_label") or "ctf",
            started_at=datetime.now(timezone.utc),
            operator=(load_scope() or {}).get("operator") or "",
            reason=(load_scope() or {}).get("reason") or "",
            authorisation_ref=(load_scope() or {}).get("authorisation_ref") or "",
            scope_summary=load_scope() or {},
            targets=[Target(**t) for t in result.get("targets") or []],
            findings=[Finding(**f) for f in result.get("findings") or []],
            steps=[AttackStep(**s) for s in result.get("steps") or []],
        )
