from __future__ import annotations

from redteam_trainer.config import engagement_cfg
from redteam_trainer.models import Service
from redteam_trainer.scope import assert_in_scope


class ReconEngine:
    """Thin wrapper that gates every plugin call with the scope validator
    and respects the `passive_only_recon` config."""

    def __init__(self, plugin) -> None:
        self.plugin = plugin
        self._passive_only = bool(engagement_cfg().get("passive_only_recon", True))

    def enumerate(self, target: str) -> list[Service]:
        if self._passive_only and getattr(self.plugin, "active", False):
            raise PermissionError(
                f"recon plugin '{getattr(self.plugin, 'name', '?')}' is active, but "
                "engagement.passive_only_recon is True. Set it to false in "
                "configs/default.yaml only if your scope.yaml is correctly "
                "constrained to your authorised lab."
            )
        assert_in_scope(target)
        return self.plugin.enumerate(target)
