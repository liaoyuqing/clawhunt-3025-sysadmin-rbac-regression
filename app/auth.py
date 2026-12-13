"""Bearer token handling and the secondary verification (step-up) facts."""
from __future__ import annotations

import time
from dataclasses import dataclass

import jwt

from app.config import settings
from app.errors import IamError


@dataclass(frozen=True)
class Principal:
    """Verified token claims. Nothing here is supplied by the client body."""

    user_id: str
    org_id: str
    amr: tuple[str, ...]
    otp_at: float | None
    exp: float


def now() -> float:
    """Single clock entry point so tests can freeze server time."""
    return time.time()


def create_access_token(
    *,
    user_id: str,
    org_id: str,
    amr: tuple[str, ...] = ("pwd", "otp"),
    otp_at: float | None = None,
    ttl_seconds: int | None = None,
) -> str:
    """Issue a token. ``otp_at`` is the epoch second of the last step-up."""
    issued = now()
    claims: dict[str, object] = {
        "sub": user_id,
        "org_id": org_id,
        "amr": list(amr),
        "iat": int(issued),
        "exp": int(issued + (ttl_seconds or settings.token_ttl_seconds)),
    }
    if otp_at is not None:
        claims["otp_at"] = float(otp_at)
    return jwt.encode(claims, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def decode_token(token: str) -> Principal:
    try:
        claims = jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm])
    except jwt.ExpiredSignatureError as exc:
        raise IamError(401, "token_expired", "Access token has expired") from exc
    except jwt.InvalidTokenError as exc:
        raise IamError(401, "invalid_token", "Access token is not valid") from exc
    amr = claims.get("amr") or []
    if not isinstance(amr, list):
        amr = []
    otp_at = claims.get("otp_at")
    return Principal(
        user_id=str(claims.get("sub", "")),
        org_id=str(claims.get("org_id", "")),
        amr=tuple(str(item) for item in amr),
        otp_at=float(otp_at) if otp_at is not None else None,
        exp=float(claims.get("exp", 0)),
    )


def secondary_verification_age(principal: Principal) -> float | None:
    """Seconds since the last step-up, or None when the token carries none."""
    if "otp" not in principal.amr or principal.otp_at is None:
        return None
    return max(0.0, now() - principal.otp_at)


def step_up_valid(principal: Principal) -> bool:
    """True only for a fresh OTP backed step-up inside the server window."""
    age = secondary_verification_age(principal)
    return age is not None and age <= settings.step_up_max_age_seconds
