# Metasploit integration — notes for forks only

This file is informational. **The shipped build does not include a live
Metasploit plugin.** Reading this file is not a substitute for reading
[AUTHORIZATION.md](../AUTHORIZATION.md).

## Why the shipped build is simulation-only

A LangGraph-driven autonomous orchestrator that calls real Metasploit
modules at scale is, definitionally, an autonomous attack platform.
Even with a "scope file" the configuration surface is too narrow to
make accidental misuse unlikely. The shipped build therefore:

- Refuses to register any live exploit plugin (test-enforced).
- Returns `would_attempt.executed == False` from the simulated plugin.
- Sets `simulated=True` on every emitted `AttackStep`.

If you fork the project to add a live integration for your own
authorized lab, treat that fork as a separate piece of software with
its own threat model and review.

## What a live integration would require

Anyone considering this should at minimum:

1. Replace `is_simulated_only()` with a function that reads from a
   signed engagement-authorization file (not just `.env`).
2. Add a `pre_run_checklist` step that the operator must answer "yes"
   to each item (target list, written authorization, kill-switch
   number, escalation contact, time window).
3. Wire `msfrpcd` over loopback only. Never expose `msfrpcd` to the
   network.
4. Add a module allowlist. The orchestrator should refuse to call any
   module not on the allowlist.
5. Add a per-step "are you sure?" confirmation on top of the existing
   LangGraph HITL interrupt.
6. Build kill-switch: a `/kill` endpoint that aborts the engagement
   and tears down any open MSF sessions.
7. Replace the in-memory `MemorySaver` checkpointer with a persistent
   one (Postgres) so the audit trail survives process restart.

If you read this list and any item feels like it's "in the way," this
is the wrong tool for your use case.

## Reference module names in the simulated plugin

`plugins/exploit/simulated_plugin.py` includes a `_TECHNIQUE_MAP` from
known CVE to the canonical Metasploit module name. This is educational
reference material — it is the same information you would find by
searching for the CVE in the MSF console. It is not a launchable
configuration.

## Authoritative documentation

- Rapid7 Metasploit RPC API: https://docs.rapid7.com/metasploit/standard-api-methods-reference/
- MITRE ATT&CK: https://attack.mitre.org/
- OWASP testing guide: https://owasp.org/www-project-web-security-testing-guide/
