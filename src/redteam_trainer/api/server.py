from __future__ import annotations

from fastapi import Depends, FastAPI
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel

from redteam_trainer import __disclaimer__, __version__
from redteam_trainer.agents import Orchestrator
from redteam_trainer.api.auth import require_api_key
from redteam_trainer.config import is_simulated_only, load_main_config, load_scope, settings
from redteam_trainer.plugins import list_plugins
from redteam_trainer.reporters import to_markdown
from redteam_trainer.scope import validate

api = FastAPI(
    title="CTF Red-Team Trainer",
    version=__version__,
    description=__disclaimer__,
)


class ScopeCheckRequest(BaseModel):
    target: str


@api.get("/health")
def health() -> dict:
    return {
        "ok": True,
        "version": __version__,
        "exploit_mode_simulated_only": is_simulated_only(),
        "scope_label": (load_scope() or {}).get("engagement_label"),
        "plugins": {cat: list_plugins(cat) for cat in (
            "llm", "recon", "vuln", "exploit", "graph", "notification",
        )},
        "disclaimer": __disclaimer__,
    }


@api.get("/config")
def config(_=Depends(require_api_key)) -> dict:
    return load_main_config()


@api.get("/scope")
def scope(_=Depends(require_api_key)) -> dict:
    return load_scope()


@api.post("/scope/check")
def scope_check(req: ScopeCheckRequest, _=Depends(require_api_key)) -> dict:
    return validate(req.target).model_dump()


@api.post("/engagement/run")
def engagement_run(_=Depends(require_api_key)) -> dict:
    """Run the orchestrator end-to-end. The HITL interrupt auto-approves
    in the absence of a checkpointer-aware caller; the API surface is
    designed for demo/teaching, not for adversarial use."""
    return Orchestrator().run()


@api.post("/engagement/run.md", response_class=PlainTextResponse)
def engagement_run_md(_=Depends(require_api_key)) -> str:
    return to_markdown(Orchestrator().run())


@api.get("/", response_class=HTMLResponse)
def dashboard() -> str:
    return _DASHBOARD


_DASHBOARD = f"""\
<!doctype html><html><head><title>CTF Red-Team Trainer</title>
<style>
 body {{ font-family: system-ui, sans-serif; max-width: 760px; margin: 40px auto; color: #222; }}
 code {{ background: #f4f4f4; padding: 2px 6px; border-radius: 4px; }}
 ul {{ line-height: 1.7; }} h1 {{ margin-bottom: 0; }} small {{ color: #888; }}
 .warn {{ background: #fff3cd; padding: 12px; border-radius: 6px; }}
</style></head>
<body>
<h1>CTF Red-Team Trainer</h1>
<small>API up. Swagger at <a href="/docs">/docs</a>.</small>
<p class="warn"><strong>Safety notice.</strong> {__disclaimer__}</p>
<h2>Endpoints</h2>
<ul>
 <li><code>GET  /scope</code> — current engagement scope</li>
 <li><code>POST /scope/check</code> — validate a target against scope</li>
 <li><code>POST /engagement/run</code> — run the orchestrator (simulated)</li>
 <li><code>POST /engagement/run.md</code> — Markdown report</li>
 <li><code>GET  /health</code>, <code>GET /config</code>, <code>GET /docs</code></li>
</ul>
</body></html>
"""


def main() -> None:
    import uvicorn

    uvicorn.run("redteam_trainer.api.server:api", host=settings.host, port=settings.port)


if __name__ == "__main__":
    main()
