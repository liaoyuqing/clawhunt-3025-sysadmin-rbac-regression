"""Real employee management and role assignment endpoints."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import select

from app.deps import RequestContext, require_permission
from app.errors import IamError
from app.models import User
from app.services import assign_role, invite_user, revoke_role, set_user_status

router = APIRouter(prefix="/api/iam", tags=["iam"])


class InviteRequest(BaseModel):
    email: str = Field(pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$", max_length=190)
    full_name: str = Field(min_length=1, max_length=120)
    site_id: str
    role_code: str | None = None


class RoleAssignmentRequest(BaseModel):
    role_code: str
    user_id: str | None = None


class StatusRequest(BaseModel):
    status: str


def _public_user(user: User) -> dict[str, object]:
    return {
        "id": user.id,
        "org_id": user.org_id,
        "site_id": user.site_id,
        "email": user.email,
        "full_name": user.full_name,
        "status": user.status,
        "totp_enabled": user.totp_enabled,
    }


@router.get("/users")
def list_users(
    ctx: RequestContext = Depends(require_permission("iam.user.read")),
    site_id: str | None = Query(default=None),
) -> dict[str, object]:
    """Employees of every club in the org; optionally narrowed to one site."""
    stmt = select(User).where(User.org_id == ctx.user.org_id, User.deleted_at.is_(None))
    if site_id:
        stmt = stmt.where(User.site_id == site_id)
    rows = list(ctx.db.scalars(stmt.order_by(User.created_at, User.email)))
    return {
        "items": [_public_user(row) for row in rows],
        "site_ids": sorted({row.site_id for row in rows}),
        "total": len(rows),
    }


@router.post("/users", status_code=status.HTTP_201_CREATED)
def create_user(
    payload: InviteRequest,
    response: Response,
    ctx: RequestContext = Depends(require_permission("iam.user.manage")),
) -> dict[str, object]:
    """Invite an employee; the invitation row is the machine readable proof."""
    user, invitation = invite_user(
        ctx.db, actor=ctx.user, principal=ctx.principal,
        email=str(payload.email), full_name=payload.full_name,
        site_id=payload.site_id, role_code=payload.role_code,
    )
    response.headers["Location"] = f"/api/iam/users/{user.id}"
    return {
        "user": _public_user(user),
        "invitation_id": invitation.id,
        "status": user.status,
    }


@router.get("/users/{user_id}")
def get_user(
    user_id: str,
    ctx: RequestContext = Depends(require_permission("iam.user.read")),
) -> dict[str, object]:
    """Positive control: reading one profile, including your own, is allowed."""
    user = ctx.db.scalar(select(User).where(User.id == user_id,
                                          User.org_id == ctx.user.org_id,
                                          User.deleted_at.is_(None)))
    if user is None:
        raise IamError(404, "user_not_found", "No such user in this org")
    return {"user": _public_user(user)}


@router.patch("/users/{user_id}")
def update_user_status(
    user_id: str,
    payload: StatusRequest,
    ctx: RequestContext = Depends(require_permission("iam.user.manage")),
) -> dict[str, object]:
    """Activate or deactivate; a self-deactivation attempt is refused."""
    result = set_user_status(ctx.db, actor=ctx.user, target_id=user_id, status=payload.status)
    return result


@router.post("/users/{user_id}/roles")
def grant_role(
    user_id: str,
    payload: RoleAssignmentRequest,
    ctx: RequestContext = Depends(require_permission("iam.role.assign")),
) -> dict[str, object]:
    """Grant a role; self-assignment 403, stale step-up 401, success 200."""
    return assign_role(ctx.db, actor=ctx.user, principal=ctx.principal,
                       target_id=user_id, role_code=payload.role_code)


@router.delete("/users/{user_id}/roles/{role_code}")
def drop_role(
    user_id: str,
    role_code: str,
    ctx: RequestContext = Depends(require_permission("iam.role.assign")),
) -> dict[str, object]:
    """Revoke a role; the sole remaining admin cannot be removed (409)."""
    return revoke_role(ctx.db, actor=ctx.user, principal=ctx.principal,
                       target_id=user_id, role_code=role_code)
