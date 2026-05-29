from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field


class Phase(str, Enum):
    PLAN = "plan"
    RECON = "recon"
    VULN = "vuln"
    DECIDE = "decide"
    EXPLOIT = "exploit"
    POST_EX = "post_exploitation"
    GRAPH = "graph"
    REPORT = "report"
    DONE = "done"


class Target(BaseModel):
    target_id: str
    host: str                                # IP or hostname
    label: str = ""
    notes: str = ""


class Service(BaseModel):
    host: str
    port: int
    protocol: Literal["tcp", "udp"] = "tcp"
    name: str | None = None
    product: str | None = None
    version: str | None = None
    banner: str | None = None


class Finding(BaseModel):
    finding_id: str
    target: str                              # host
    service: Service | None = None
    severity: Literal["critical", "high", "medium", "low", "info"] = "info"
    cve: str | None = None
    title: str
    description: str = ""
    remediation: str = ""


class AttackStep(BaseModel):
    """One node in the attack graph and one row in the LangGraph state.

    Steps emitted in EXPLOIT or POST_EX phases are SIMULATED — `simulated`
    is True always in the shipped build. A would-be exploit produces a
    `would_attempt` payload that describes what an operator could try
    manually in their authorized lab.
    """

    step_id: str
    phase: Phase
    target: str
    summary: str
    detail: str = ""
    technique_id: str | None = None          # MITRE ATT&CK-style (e.g. T1190)
    simulated: bool = True
    would_attempt: dict | None = None
    timestamp: datetime


class Engagement(BaseModel):
    engagement_id: str
    label: str
    started_at: datetime
    operator: str = ""
    reason: str = ""
    authorisation_ref: str = ""
    scope_summary: dict = Field(default_factory=dict)
    targets: list[Target] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    steps: list[AttackStep] = Field(default_factory=list)


class ScopeDecision(BaseModel):
    allowed: bool
    target: str
    reason: str = ""
