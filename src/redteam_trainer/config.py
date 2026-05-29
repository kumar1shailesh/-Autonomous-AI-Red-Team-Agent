from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    trainer_api_key: str | None = None
    trainer_config_path: str = str(REPO_ROOT / "configs" / "default.yaml")

    host: str = "127.0.0.1"
    port: int = 8700
    disable_auth: bool = False

    ollama_base_url: str = "http://localhost:11434"
    openai_api_key: str | None = None
    anthropic_api_key: str | None = None

    neo4j_uri: str | None = None
    neo4j_user: str | None = None
    neo4j_password: str | None = None

    # SAFETY: this env var is acknowledged but ignored — the shipped build
    # always runs in simulated mode. Real exploit integration requires a
    # fork that you maintain in your own authorized lab.
    exploit_mode: str = "simulated"


settings = Settings()


@lru_cache(maxsize=1)
def load_main_config() -> dict[str, Any]:
    path = Path(settings.trainer_config_path)
    if not path.exists():
        return {}
    with path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    return data if isinstance(data, dict) else {}


def _load(name: str) -> dict[str, Any]:
    path = REPO_ROOT / "configs" / name
    if not path.exists():
        return {}
    with path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    return data if isinstance(data, dict) else {}


@lru_cache(maxsize=1)
def load_scope() -> dict[str, Any]:
    return _load("scope.yaml")


@lru_cache(maxsize=1)
def load_cve_db() -> dict[str, Any]:
    return _load("cve_db.yaml")


def selected_plugin(category: str) -> str:
    return ((load_main_config().get("plugins") or {}).get(category)) or ""


def llm_settings(provider: str) -> dict[str, Any]:
    return (load_main_config().get("llm") or {}).get(provider) or {}


def engagement_cfg() -> dict[str, Any]:
    return load_main_config().get("engagement") or {}


def is_simulated_only() -> bool:
    """Always True in the shipped build. The function exists so plugins can
    check the gate uniformly — and so a future maintainer who wants to
    extend the framework must explicitly change one return value here,
    making the audit trail unambiguous."""
    cfg = load_main_config().get("exploit_mode", "simulated")
    return cfg == "simulated"
