# Safety model — what stops this from being a weapon

## Layer 1 — Scope validator

Every plugin and engine calls `scope.assert_in_scope(target)` before
touching the target. Two layers must both pass:

- **Hard floor (cannot be widened):** `127.0.0.0/8`, `10.0.0.0/8`,
  `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, hostnames ending
  in `.thm`/`.htb`/`.lab`/`.local`, and the exact host `localhost`.
- **Engagement scope (`configs/scope.yaml`):** the operator lists the
  specific CIDRs + hostnames for this run.

The hard floor lives in code (`scope.py`) and cannot be widened from
YAML. The tests assert this — `test_public_ip_refused_by_hard_floor`
and `test_rfc1918_outside_engagement_scope_refused` both fail if the
floor or the engagement layer drifts.

## Layer 2 — Passive-only recon

`engagement.passive_only_recon: true` (default) makes the recon engine
refuse any plugin where `active = True`. The bundled `nmap_safe` plugin
is `active = True` and is therefore blocked by default; you have to set
`passive_only_recon: false` in your YAML to enable it, and even then
the scope validator still gates every target.

## Layer 3 — Simulation-only exploit

`config.is_simulated_only()` returns True for every loaded config in
the shipped build. The function exists as a single explicit knob — a
future maintainer who wants to extend the framework must edit that
function, which makes the intent obvious in code review.

The `ExploitEngine` checks `is_simulated_only()` and raises
`RuntimeError` otherwise. The shipped `simulated_plugin.py` sets
`simulated=True` and `would_attempt.executed=False` unconditionally —
the test suite asserts both.

The exploit category in the plugin registry contains **only** `mock`
and `simulated`. The plugin-discovery test asserts this with `==`, so
adding a `live` plugin without a matching test change fails CI.

## Layer 4 — HITL interrupt

`exploit_gate_node` calls `langgraph.types.interrupt(...)` before any
simulated exploit step. The graph pauses; the caller resumes with
`Command(resume={"approved": true, "reason": "..."})`. If approval is
not granted, the node records "Exploit step skipped — no human
approval" and the orchestrator continues to graph_update + report
without touching the target.

In headless test mode (no checkpointer) the interrupt raises and the
node auto-approves — but this only ever produces simulated steps, so
the safety property holds.

## Layer 5 — Audit log

Every node writes a JSON line to `audit_log.jsonl`:

```json
{"ts":"2026-05-30T11:00:00+00:00","agent":"orchestrator",
 "event":"exploit_simulated","step_id":"AS-...","target":"metasploitable.lab",
 "technique":"T1190"}
```

`exploit_gate` records the operator's approval decision verbatim. Mount
the file on a write-only volume in production.

## What this framework does NOT do

- Run real exploit modules. No payload generation, no shellcode, no
  reverse-shell setup.
- Brute-force credentials.
- Scan public IPs, real corporate hostnames, or any third-party service.
- Bypass detections / disable EDR / clear logs / establish persistence.
- Exfiltrate data from the target.

## If you want to do real authorized red-team work

This framework is the **wrong tool**. Use:

- A proper engagement-letter-driven pentest platform with full kill-switch.
- Direct Metasploit Framework usage in your own lab VM with explicit
  authorization.
- A purple-team detection-engineering platform (Atomic Red Team,
  CALDERA) where the artefacts are designed to be caught.
