# CTF Red-Team Trainer — LangGraph + simulated exploits + Neo4j attack graph

> **Authorized lab / CTF training only.** This framework is scoped to RFC
> 1918, loopback, and `.thm` / `.htb` / `.lab` / `.local` hosts. The
> exploit engine is **simulation-only** — it never runs real exploit
> modules. The Metasploit integration is a documented extension point,
> not shipped live. **Read [AUTHORIZATION.md](AUTHORIZATION.md) before
> running.**

LangGraph-orchestrated agent that walks through `plan → recon → vuln →
decide → exploit (simulated) → graph_update → report`. Pauses at the
exploit step for **human-in-the-loop approval** via `langgraph.interrupt`.
Persists the attack graph to Neo4j (or in-memory). All plugins are
swappable.

## Architecture

```
                      ┌──── configs/ ─────────┐
                      │ default.yaml          │
                      │ scope.yaml            │
                      │ cve_db.yaml           │
                      └───────────┬───────────┘
                                  │
                          ┌───────▼────────┐
                          │   scope.py     │   ← two-layer scope validator
                          └───────┬────────┘
                                  │
   ┌────────────┐         ┌───────▼────────┐         ┌───────────────┐
   │  LangGraph │◀────────│  Orchestrator  │────────▶│ MemorySaver   │
   │   nodes    │         │ build_graph()  │         │ (HITL state)  │
   └────────────┘         └────────────────┘         └───────────────┘
        │
        ▼
plan → recon → vuln → decide → exploit_gate ─(interrupt)─▶ exploit (SIM)
                                                                │
                                       ┌────────────────────────┘
                                       ▼
                              graph_update → report → END
```

## Layered safety

| Layer | What it does |
| --- | --- |
| **Hard floor** (code) | `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `*.thm/.htb/.lab/.local`, `localhost`. Anything else is refused before any plugin runs. |
| **Engagement scope** (YAML) | `configs/scope.yaml` lists specific CIDRs + hostnames. Can only narrow, never widen, the hard floor. |
| **Passive-only recon** (default) | `engagement.passive_only_recon: true` blocks active plugins until explicitly disabled. |
| **Simulation-only exploit** | `is_simulated_only()` returns True in this build. Changing it requires editing one function in `config.py` — auditable in code review. |
| **HITL interrupt** | LangGraph `interrupt(...)` pauses before any simulated exploit step. Resume requires explicit `{"approved": true}`. |
| **Audit log** | Append-only JSON-Lines `audit_log.jsonl` on every node. |

## Plugins shipped

| Category | Plugins |
| --- | --- |
| **LLM** | `mock` (default for tests), `ollama` (open-source local), `openai`, `anthropic` |
| **Recon** | `mock` (default, deterministic), `passive_dns` (DNS resolution only), `nmap_safe` (active — blocked by default) |
| **Vuln** | `cve_offline` (default, bundled tiny DB), `mock` |
| **Exploit** | `simulated` (default — emits `would_attempt` payload), `mock` (returns None). **No live exploit plugin is shipped.** |
| **Graph** | `mock` (in-memory), `neo4j` |
| **Notification** | `log` |

Add your own — see [docs/plugins.md](docs/plugins.md).

## Quickstart

```powershell
git clone https://github.com/kumar1shailesh/-Autonomous-AI-Red-Team-Agent.git
cd -Autonomous-AI-Red-Team-Agent
python -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -e .

# Confirm your scope file — REQUIRED before any run
cat configs/scope.yaml

# Validate a target against the scope
trainer scope-check metasploitable.lab     # allowed
trainer scope-check 8.8.8.8                # refused (not in hard floor)

# Run the full engagement (simulated exploits, HITL auto-approves in CLI mode)
trainer run --output markdown

# API
copy .env.example .env       # set TRAINER_API_KEY
trainer-serve                # http://127.0.0.1:8700/
```

## API

All POSTs require `X-Api-Key: $TRAINER_API_KEY` unless `DISABLE_AUTH=true`.

| Endpoint | Purpose |
| --- | --- |
| `GET  /scope` | Current engagement scope. |
| `POST /scope/check` | Validate a target string against the scope. |
| `POST /engagement/run` | Run the orchestrator end-to-end (simulated). |
| `POST /engagement/run.md` | Same, Markdown report. |
| `GET  /health`, `GET /config`, `GET /docs` | Health, config, Swagger UI. |

## What the orchestrator does

1. **plan** — reads `configs/scope.yaml` and emits one `Target` per
   hostname.
2. **recon** — calls the configured recon plugin, gated by
   `scope.assert_in_scope`. With the default `mock` plugin you get
   deterministic, canned services for `metasploitable.lab`,
   `juiceshop.lab`, etc.
3. **vuln** — looks up the discovered (product, version) pairs against
   the bundled CVE database. Emits `Finding` objects with MITRE ATT&CK
   technique IDs.
4. **decide** — picks the highest-severity finding as the candidate for
   the exploit step.
5. **exploit_gate** — `langgraph.interrupt(...)` pauses for human
   approval. Resume with `Command(resume={"approved": true})`.
6. **exploit** — if approved, the simulated plugin emits an `AttackStep`
   with `simulated=True` and a `would_attempt` payload that documents
   the canonical Metasploit module name (educational reference only —
   the framework never invokes it).
7. **graph_update** — every step is upserted to the graph plugin (mock
   or Neo4j).
8. **report** — fires the notification plugin and writes the audit
   record.

## Tests

```powershell
pytest -q
```

The pytest suite hard-asserts:
- The exploit category contains **only** `mock` + `simulated` (no live
  plugin ever drifts in).
- Public IPs / hostnames are refused at the hard-floor layer.
- RFC1918 addresses outside the engagement YAML are refused at the
  engagement layer.
- The simulated exploit plugin emits `would_attempt.executed == False`.
- Every step in the orchestrator's output has `simulated=True`.

## Docs

- [docs/architecture.md](docs/architecture.md) — components and data flow.
- [docs/safety.md](docs/safety.md) — every safety layer explained.
- [docs/plugins.md](docs/plugins.md) — add a recon/vuln/graph plugin in 3 lines.
- [docs/neo4j.md](docs/neo4j.md) — bring up Neo4j locally for attack-graph viz.
- [docs/msf_integration.md](docs/msf_integration.md) — extension notes if
  you maintain your own authorized lab fork.
- [AUTHORIZATION.md](AUTHORIZATION.md) — what scope is allowed and why.

## License

MIT
