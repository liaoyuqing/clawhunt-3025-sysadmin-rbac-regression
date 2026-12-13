"""FastAPI application factory for the identity and role foundation."""
from __future__ import annotations

from fastapi import FastAPI
from sqlalchemy import text

from app.db import engine
from app.errors import IamError, iam_error_handler
from app.routers import iam_users, probes


def create_app() -> FastAPI:
    app = FastAPI(
        title="Membership Space Platform - IAM permission regression target",
        version="1.0.0",
        description="Identity, roles and data scope foundation used by the sys_admin suite.",
    )
    app.add_exception_handler(IamError, iam_error_handler)
    app.include_router(probes.router)
    app.include_router(iam_users.router)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/ready")
    def ready() -> dict[str, str]:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        return {"status": "ready"}

    return app


app = create_app()
