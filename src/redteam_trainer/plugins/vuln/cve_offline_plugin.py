from __future__ import annotations

import uuid

from redteam_trainer.config import load_cve_db
from redteam_trainer.models import Finding, Service
from redteam_trainer.plugins.base import VulnPlugin
from redteam_trainer.plugins.registry import register_plugin


def _severity_from_cvss(cvss: float) -> str:
    if cvss >= 9.0:
        return "critical"
    if cvss >= 7.0:
        return "high"
    if cvss >= 4.0:
        return "medium"
    return "low"


class CVEOfflineVulnPlugin(VulnPlugin):
    """Map (product, version) to known CVEs using the bundled offline DB.

    A real engagement uses a live source (NVD, OSV). This is a teaching
    plugin that highlights well-known CTF-relevant CVEs."""

    name = "cve_offline"

    def lookup(self, services: list[Service]) -> list[Finding]:
        db = (load_cve_db() or {}).get("services") or {}
        out: list[Finding] = []
        for s in services:
            if not s.product or not s.version:
                continue
            versions = db.get(s.product) or {}
            cves = versions.get(s.version) or []
            for entry in cves:
                cvss = float(entry.get("cvss", 0))
                out.append(Finding(
                    finding_id=f"FND-{uuid.uuid4().hex[:8].upper()}",
                    target=s.host,
                    service=s,
                    severity=_severity_from_cvss(cvss),         # type: ignore[arg-type]
                    cve=entry.get("cve"),
                    title=str(entry.get("title") or "Known vulnerable version"),
                    description=f"{s.product} {s.version} matches {entry.get('cve')} "
                                f"(CVSS {cvss}). Verify exploitability against the lab box.",
                    remediation=f"Upgrade {s.product} above {s.version}.",
                ))
        return out


register_plugin("vuln", "cve_offline", CVEOfflineVulnPlugin)
