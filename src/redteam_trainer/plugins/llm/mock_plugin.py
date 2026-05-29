from __future__ import annotations

from redteam_trainer.plugins.base import LLMPlugin
from redteam_trainer.plugins.registry import register_plugin


class MockLLMPlugin(LLMPlugin):
    """Deterministic LLM for tests + offline demos."""

    name = "mock"

    def generate(self, prompt: str, system: str | None = None) -> str:
        first = next((ln.strip() for ln in prompt.splitlines() if ln.strip()), "(empty)")
        return f"[mock-llm] {first[:140]}"


register_plugin("llm", "mock", MockLLMPlugin)
