from __future__ import annotations

from redteam_trainer.agents import Orchestrator


def test_full_engagement_runs_and_emits_steps():
    result = Orchestrator().run()
    assert result["engagement_id"]
    assert result["targets"]
    # At least one finding should come back (metasploitable + dvwa + ctf-host
    # all have CVE-mapped services).
    assert result["findings"]
    # Recon + vuln + at least one simulated exploit step.
    assert len(result["steps"]) >= 3
    # No real (non-simulated) step ever.
    assert all(s["simulated"] for s in result["steps"])


def test_findings_reference_known_cves():
    result = Orchestrator().run()
    cves = {f.get("cve") for f in result["findings"] if f.get("cve")}
    assert "CVE-2011-2523" in cves or "CVE-2021-41773" in cves


def test_attack_steps_carry_technique_ids():
    result = Orchestrator().run()
    techniques = {s.get("technique_id") for s in result["steps"]
                  if s.get("technique_id")}
    assert techniques            # something like T1190 / T1595 should appear
