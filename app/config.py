"""Runtime configuration, read from environment variables only."""
from __future__ import annotations

import os
from dataclasses import dataclass


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    return int(raw) if raw else default


@dataclass(frozen=True)
class Settings:
    """Settings snapshot. Every value comes from the environment."""

    database_url: str = os.environ.get("DATABASE_URL", "sqlite+pysqlite:///./iam_local.db")
    jwt_secret: str = os.environ.get("IAM_JWT_SECRET", "local-regression-secret")
    jwt_algorithm: str = "HS256"
    token_ttl_seconds: int = _env_int("IAM_TOKEN_TTL", 3600)
    step_up_max_age_seconds: int = _env_int("IAM_STEP_UP_MAX_AGE", 300)
    role_matrix_path: str = os.environ.get("IAM_ROLE_MATRIX", "role_matrix.yml")
    fault: str = os.environ.get("IAM_FAULT", "")


settings = Settings()
