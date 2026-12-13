"""FastAPI dependencies: bearer auth, per-request context and require_permission."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.auth import Principal, decode_token
from app.config import settings
from app.db import get_db
from app.errors import IamError
from app.models import User
from app.permissions import REGISTRY_BY_CODE, REGISTRY_CODES
from app.services import effective_permissions

bearer_scheme = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class RequestContext:
    """Everything a route needs: the actor row, token facts and the session."""

    db: Session
    user: User
    principal: Principal


def _principal_from_request(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None,
    db: Session,
) -> tuple[User, Principal]:
    token = credentials.credentials if credentials else request.cookies.get("iam_token")
    if not token:
        raise IamError(401, "not_authenticated", "A bearer token is required")
    principal = decode_token(token)
    if not principal.user_id or not principal.org_id:
        raise IamError(401, "invalid_token", "Token is missing sub or org_id")
    user = db.get(User, principal.user_id)
    if user is None or user.deleted_at is not None:
        raise IamError(401, "invalid_token", "Token subject no longer exists")
    if user.status != "active":
        raise IamError(403, "account_disabled", "The account is not active")
    if user.org_id != principal.org_id:
        raise IamError(403, "org_mismatch", "Token org does not match the account")
    return user, principal


def require_permission(code: str | None = None):
    """Dependency factory; without an argument it reads the path parameter."""

    async def dependency(
        request: Request,
        credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
        db: Annotated[Session, Depends(get_db)],
    ) -> RequestContext:
        user, principal = _principal_from_request(request, credentials, db)
        wanted = code or request.path_params.get("code", "")
        if wanted not in REGISTRY_BY_CODE:
            raise IamError(404, "unknown_permission", f"{wanted!r} is not a registered permission")
        granted = REGISTRY_CODES if settings.fault == "grant_all_permissions" else effective_permissions(db, user)
        if wanted not in granted:
            raise IamError(403, "permission_denied",
                           f"Missing permission {wanted}",
                           permission=wanted)
        return RequestContext(db=db, user=user, principal=principal)

    return dependency


CurrentContext = Annotated[RequestContext, Depends(require_permission())]
