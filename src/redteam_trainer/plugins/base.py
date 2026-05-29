from __future__ import annotations

from abc import ABC, abstractmethod

from redteam_trainer.models import AttackStep, Finding, Service


class LLMPlugin(ABC):
    name: str = "base_llm"

    @abstractmethod
    def generate(self, prompt: str, system: str | None = None) -> str: ...


class ReconPlugin(ABC):
    """Identify exposed services on an authorised target. Passive plugins
    consult public OSINT only; active plugins talk to the target. Either
    way, the orchestrator gates every call with `scope.assert_in_scope`."""

    name: str = "base_recon"
    active: bool = False        # `True` means the plugin sends packets to the target

    @abstractmethod
    def enumerate(self, target: str) -> list[Service]: ...


class VulnPlugin(ABC):
    """Map services to known CVEs."""

    name: str = "base_vuln"

    @abstractmethod
    def lookup(self, services: list[Service]) -> list[Finding]: ...


class ExploitPlugin(ABC):
    """ALWAYS simulated in the shipped build.

    `attempt` MUST NOT issue real exploit traffic. It returns an
    `AttackStep` whose `simulated=True` and `would_attempt` payload
    describes what an operator could try manually in their lab. The
    `is_simulated_only()` config flag is enforced by the engine layer."""

    name: str = "base_exploit"

    @abstractmethod
    def attempt(self, finding: Finding) -> AttackStep | None: ...


class GraphPlugin(ABC):
    """Persist the attack graph for later visualisation."""

    name: str = "base_graph"

    @abstractmethod
    def upsert_step(self, step: AttackStep) -> None: ...

    @abstractmethod
    def snapshot(self) -> list[dict]: ...


class NotificationPlugin(ABC):
    name: str = "base_notify"

    @abstractmethod
    def send(self, *, subject: str, body: str, **meta) -> bool: ...
