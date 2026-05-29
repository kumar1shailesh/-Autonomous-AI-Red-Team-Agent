from __future__ import annotations

import hmac
import os

from fastapi import Header, HTTPException, status

from redteam_trainer.config import settings


def require_api_key(x_api_key: str | None = Header(default=None)) -> None:
    if os.getenv("DISABLE_AUTH", "").lower() in {"1", "true", "yes"} or settings.disable_auth:
        return
    expected = settings.trainer_api_key
    if not expected:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="TRAINER_API_KEY is not set.",
        )
    if not x_api_key or not hmac.compare_digest(x_api_key, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-Api-Key.",
        )
