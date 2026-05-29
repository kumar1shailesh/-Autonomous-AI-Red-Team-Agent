# Architecture

```
              ┌──── configs/default.yaml ────┐
              │ + scope.yaml + cve_db.yaml   │
              └──────────────┬───────────────┘
                             │
                  ┌──────────▼──────────┐
                  │   scope.validate    │ (two-layer)
                  └──────────┬──────────┘
                             │
              ┌──────────────▼──────────────┐
              │   LangGraph state machine   │
              │   build_graph_with_memory   │
              └──┬────┬────┬────┬───┬───┬───┘
                 ▼    ▼    ▼    ▼   ▼   ▼
              plan recon vuln dec exg exp  graph_update → report
                                  ▲   ▲
                                  │   │
                                  HITL interrupt (langgraph.types.interrupt)
```

## LangGraph state

`TypedDict`-based state with two reducer-tracked lists (`steps`,
`findings`, etc.) so each node returns only its delta. Memory checkpointer
makes `interrupt(...)` resumable — the engagement state survives the
pause and resumes when the caller sends
`Command(resume={"approved": true})`.

## Scope validator — two layers

`scope.validate(target)` runs both layers and returns a `ScopeDecision`:

1. **Hard floor (code-level)** — only RFC 1918 / loopback / CGNAT /
   `*.thm`/`.htb`/`.lab`/`.local`. Cannot be widened from YAML.
2. **Engagement scope (YAML)** — `configs/scope.yaml` lists the specific
   CIDRs + hostnames in scope for this run. At least one must match.

Both layers must say yes. The reason is a human string written to the
audit log alongside every refusal.

## Exploit engine — defence in depth

`ExploitEngine.attempt(finding)` does THREE checks before delegating to
the plugin:

1. `is_simulated_only()` — refuses if config asks for non-simulated mode
   (always returns True in the shipped build).
2. `scope.assert_in_scope(finding.target)` — refuses off-scope targets.
3. The plugin itself (`simulated_plugin.py`) also calls
   `assert_in_scope`. Belt + braces + suspenders.

The plugin's output sets `simulated=True` and `would_attempt.executed=False`
unconditionally. The test suite asserts these.

## Attack graph

Every `AttackStep` is upserted via the configured graph plugin. The mock
plugin keeps a list in memory; the Neo4j plugin writes `(:Target)-[:STEP
{technique, phase, simulated, ts}]->(:Step)` nodes. The Cypher is in
`plugins/graph/neo4j_plugin.py`.

## Where the LLM fits

Currently the LLM is used only for the `report` phase's summary message
and for any operator-facing free-text via the notification plugin. The
graph nodes are deterministic — no LLM-driven branching, no
tool-calling-to-shell paths. Adding LLM-driven decisions is a future
extension and should be gated behind explicit operator approval.
