# Writing a plugin

Contracts live in [src/redteam_trainer/plugins/base.py](../src/redteam_trainer/plugins/base.py).
Plugin modules under `src/redteam_trainer/plugins/<category>/` are
auto-discovered.

## Three-line pattern

```python
from redteam_trainer.plugins import ReconPlugin, register_plugin
from redteam_trainer.models import Service
from redteam_trainer.scope import assert_in_scope


class CertTransparencyReconPlugin(ReconPlugin):
    name = "cert_transparency"
    active = False     # public OSINT — does not send packets to the target

    def enumerate(self, target: str) -> list[Service]:
        assert_in_scope(target)
        ...
        return []


register_plugin("recon", "cert_transparency", CertTransparencyReconPlugin)
```

Every recon and exploit plugin **must** call `assert_in_scope(target)`
as its first line. The test suite asserts this for the shipped plugins;
when you add a new one, write a matching test that asserts the
`PermissionError` is raised for an off-scope target.

## Contracts

| Category | Interface |
| --- | --- |
| `LLMPlugin` | `generate(prompt, system=None) -> str` |
| `ReconPlugin` | `enumerate(target) -> list[Service]`; class attr `active: bool` |
| `VulnPlugin` | `lookup(services) -> list[Finding]` |
| `ExploitPlugin` | `attempt(finding) -> AttackStep | None`; MUST set `simulated=True` |
| `GraphPlugin` | `upsert_step(step)` + `snapshot() -> list[dict]` |
| `NotificationPlugin` | `send(*, subject, body, **meta) -> bool` |

## Suggested next plugins

- **`recon/cert_transparency`** — public CT-log query for subdomains.
- **`recon/passive_search`** — Shodan / Censys lookups (uses your own
  API key; OSINT only).
- **`vuln/osv`** — live OSV.dev lookup instead of the bundled offline DB.
- **`vuln/nuclei_template`** — read nuclei YAML templates and emit
  Findings (no execution; just classification).
- **`graph/json_file`** — write the attack graph to a flat JSON file
  for offline visualisation.

## What this framework explicitly does not accept

The plugin registry will load anything you `register_plugin(...)`, but
the test suite hard-asserts:

```python
assert set(list_plugins("exploit")) == {"mock", "simulated"}
```

If you fork the project and add a live exploit plugin, change this
assertion explicitly — that is the moment to add the documentation,
authorization, and operator-confirmation flow the live plugin requires.
