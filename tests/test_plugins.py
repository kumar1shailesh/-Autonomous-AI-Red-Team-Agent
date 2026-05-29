from __future__ import annotations

from redteam_trainer.plugins import get_plugin, list_plugins


def test_all_plugin_categories_discovered():
    assert {"mock", "ollama", "openai", "anthropic"} <= set(list_plugins("llm"))
    assert {"mock", "passive_dns", "nmap_safe"} <= set(list_plugins("recon"))
    assert {"mock", "cve_offline"} <= set(list_plugins("vuln"))
    # Only "mock" and "simulated" should be present — there is NO live exploit plugin
    # shipped. This is asserted to prevent accidental drift.
    assert set(list_plugins("exploit")) == {"mock", "simulated"}
    assert {"mock", "neo4j"} <= set(list_plugins("graph"))
    assert {"log"} <= set(list_plugins("notification"))


def test_recon_mock_returns_services_for_metasploitable():
    plugin = get_plugin("recon", "mock")
    services = plugin.enumerate("metasploitable.lab")
    assert any(s.product == "vsftpd" for s in services)
    assert any(s.port == 80 for s in services)


def test_recon_mock_refuses_off_scope_target():
    import pytest
    plugin = get_plugin("recon", "mock")
    with pytest.raises(PermissionError):
        plugin.enumerate("8.8.8.8")


def test_vuln_cve_offline_finds_vsftpd_backdoor():
    from redteam_trainer.models import Service
    vuln = get_plugin("vuln", "cve_offline")
    findings = vuln.lookup([Service(host="metasploitable.lab", port=21,
                                    product="vsftpd", version="2.3.4")])
    assert findings
    assert findings[0].cve == "CVE-2011-2523"
    assert findings[0].severity == "critical"


def test_exploit_simulated_emits_simulated_step():
    from redteam_trainer.models import Finding, Service
    finding = Finding(
        finding_id="F1", target="metasploitable.lab",
        service=Service(host="metasploitable.lab", port=21,
                        product="vsftpd", version="2.3.4"),
        severity="critical", cve="CVE-2011-2523",
        title="vsftpd backdoor",
    )
    step = get_plugin("exploit", "simulated").attempt(finding)
    assert step is not None
    assert step.simulated is True
    assert step.would_attempt["executed"] is False
    # Canonical Metasploit module name (educational reference, not executed).
    msf_module = step.would_attempt["canonical_msf_module"]
    assert msf_module.startswith(("exploit/", "auxiliary/", "post/"))


def test_exploit_simulated_refuses_off_scope():
    import pytest
    from redteam_trainer.models import Finding
    finding = Finding(
        finding_id="F2", target="8.8.8.8",
        severity="high", cve="CVE-2011-2523",
        title="should not be allowed",
    )
    with pytest.raises(PermissionError):
        get_plugin("exploit", "simulated").attempt(finding)


def test_graph_mock_persists_steps():
    from datetime import datetime, timezone
    from redteam_trainer.models import AttackStep, Phase
    g = get_plugin("graph", "mock")
    g.upsert_step(AttackStep(
        step_id="S1", phase=Phase.RECON, target="metasploitable.lab",
        summary="t", timestamp=datetime.now(timezone.utc),
    ))
    assert len(g.snapshot()) == 1
