"""Run the orchestrator against the bundled lab scope and print the report."""
from __future__ import annotations

from redteam_trainer.agents import Orchestrator
from redteam_trainer.reporters import to_markdown


def main() -> None:
    print(to_markdown(Orchestrator().run()))


if __name__ == "__main__":
    main()
