from __future__ import annotations

import pytest

from redteam_trainer.engine import ExploitEngine, ReconEngine
from redteam_trainer.models import Finding
from redteam_trainer.plugins import get_plugin


def test_recon_engine_refuses_active_when_passive_only():
    """nmap_safe is active=True; with engagement.passive_only_recon=True
    (the default) the engine must refuse."""
    engine = ReconEngine(get_plugin("recon", "nmap_safe"))
    with pytest.raises(PermissionError):
        engine.enumerate("metasploitable.lab")


def test_exploit_engine_refuses_off_scope_target():
    engine = ExploitEngine(get_plugin("exploit", "simulated"))
    with pytest.raises(PermissionError):
        engine.attempt(Finding(
            finding_id="F", target="evil.example",
            severity="critical", cve="CVE-2011-2523",
            title="off scope",
        ))


def test_exploit_engine_emits_simulated_step_in_scope():
    engine = ExploitEngine(get_plugin("exploit", "simulated"))
    step = engine.attempt(Finding(
        finding_id="F", target="metasploitable.lab",
        severity="critical", cve="CVE-2011-2523",
        title="ok",
    ))
    assert step is not None
    assert step.simulated is True
