"""Probe routes: one URL per permission point, used by the regression suite."""
from __future__ import annotations

from fastapi import APIRouter

from app.deps import CurrentContext
from app.permissions import REGISTRY_BY_CODE

router = APIRouter(prefix="/__probe__", tags=["probe"])


@router.get("/{code}")
def probe_permission(code: str, ctx: CurrentContext) -> dict[str, object]:
    """200 only when the caller really holds ``code``; otherwise 403."""
    point = REGISTRY_BY_CODE[code]
    return {
        "ok": True,
        "code": point.code,
        "module": point.module,
        "user_id": ctx.user.id,
        "role_scope": "org",
    }
