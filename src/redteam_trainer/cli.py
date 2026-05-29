from __future__ import annotations

import typer
from rich.console import Console
from rich.table import Table

from redteam_trainer import __disclaimer__
from redteam_trainer.agents import Orchestrator
from redteam_trainer.reporters import to_json, to_markdown
from redteam_trainer.scope import validate

app = typer.Typer(add_completion=False, help="CTF / lab red-team training orchestrator")
console = Console()


@app.command()
def scope_check(target: str = typer.Argument(...)) -> None:
    """Validate a target against the scope (hard-floor + engagement)."""
    d = validate(target)
    if d.allowed:
        console.print(f"[green]ALLOWED[/green] {target} — {d.reason}")
    else:
        console.print(f"[red]REFUSED[/red] {target} — {d.reason}")
        raise typer.Exit(1)


@app.command()
def run(output: str = typer.Option("markdown", "--output", "-o")) -> None:
    """Run the orchestrator (simulated exploits only)."""
    result = Orchestrator().run()
    if output == "json":
        print(to_json(result))
    else:
        print(to_markdown(result))


@app.command("plugins")
def list_plugins_cmd() -> None:
    from redteam_trainer.plugins import list_plugins
    for cat in ("llm", "recon", "vuln", "exploit", "graph", "notification"):
        console.print(f"[bold]{cat}[/bold]: " + ", ".join(list_plugins(cat)))


@app.callback()
def _disclaimer() -> None:
    """trainer — authorized lab / CTF training."""
    console.print(f"[dim]{__disclaimer__}[/dim]")


if __name__ == "__main__":
    app()
