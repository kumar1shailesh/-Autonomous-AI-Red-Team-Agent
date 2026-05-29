from __future__ import annotations


_DISCLAIMER = (
    "_Authorized lab / CTF training only. Exploit steps are SIMULATED — the "
    "framework does not run real exploit modules. See AUTHORIZATION.md._"
)


def to_markdown(payload: dict) -> str:
    lines = [f"# Engagement {payload.get('engagement_id', '?')}", ""]

    targets = payload.get("targets") or []
    lines.append(f"**Targets:** {len(targets)}")
    for t in targets:
        lines.append(f"- `{t.get('host')}` (label: {t.get('label') or '—'})")

    services = payload.get("services") or []
    lines.append(""); lines.append(f"**Services discovered:** {len(services)}")
    for s in services:
        lines.append(f"- `{s.get('host')}:{s.get('port')}` "
                     f"{s.get('product') or s.get('name') or '?'} {s.get('version') or ''}")

    findings = payload.get("findings") or []
    lines.append(""); lines.append(f"**Findings:** {len(findings)}")
    for f in findings:
        sev = (f.get("severity") or "info").upper()
        cve = f" `{f['cve']}`" if f.get("cve") else ""
        lines.append(f"- [{sev}]{cve} `{f.get('target')}` — {f.get('title')}")

    steps = payload.get("steps") or []
    lines.append(""); lines.append(f"**Steps (simulated):** {len(steps)}")
    for s in steps:
        sim = "SIM" if s.get("simulated") else "REAL"
        tid = f" [{s.get('technique_id')}]" if s.get("technique_id") else ""
        lines.append(f"- [{sim}]{tid} `{s.get('phase')}` "
                     f"`{s.get('target')}` — {s.get('summary')}")

    lines.append(""); lines.append(_DISCLAIMER)
    return "\n".join(lines)
