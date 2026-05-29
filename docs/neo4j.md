# Neo4j attack-graph setup

The `neo4j` graph plugin persists every `AttackStep` to Neo4j so you can
visualise the engagement as a graph.

## Run Neo4j locally

```powershell
docker run --name ctf-neo4j -d ^
  -p 7474:7474 -p 7687:7687 ^
  -e NEO4J_AUTH=neo4j/changeme123 ^
  neo4j:5
```

Browser at http://localhost:7474 (login `neo4j` / `changeme123`).

## Configure the plugin

In `.env`:

```
NEO4J_URI=bolt://localhost:7687
NEO4J_USER=neo4j
NEO4J_PASSWORD=changeme123
```

In `configs/default.yaml`:

```yaml
plugins:
  graph: neo4j
neo4j:
  uri: bolt://localhost:7687
  database: neo4j
```

## Schema

Each `AttackStep` becomes:

```
(t:Target {host})-[:STEP]->(s:Step {
   step_id, phase, target, summary, technique, simulated, ts
})
```

## Useful Cypher queries

```cypher
// All targets touched in any engagement
MATCH (t:Target) RETURN t.host;

// Latest 20 simulated steps
MATCH (s:Step {simulated: true})
RETURN s
ORDER BY s.ts DESC LIMIT 20;

// Distinct MITRE techniques surfaced
MATCH (s:Step) WHERE s.technique <> ""
RETURN s.technique, count(*) ORDER BY count(*) DESC;

// Path: every step against a specific lab box
MATCH (t:Target {host: "metasploitable.lab"})-[:STEP]->(s:Step)
RETURN s ORDER BY s.ts;
```

## If Neo4j isn't running

The plugin silently falls back to no-ops — `upsert_step` does nothing,
`snapshot()` returns an empty list. The rest of the orchestrator still
runs. Swap to the `mock` graph plugin for a deterministic in-memory
record.
