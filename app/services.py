"""Role matrix loading plus the three privilege-escalation guards."""
from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path

import yaml
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.auth import Principal, secondary_verification_age, step_up_valid
from app.config import settings
from app.errors import IamError
from app.models import AuditLog, Invitation, Role, User, UserRole, new_id, utcnow
from app.permissions import ALLOWED, REGISTRY_BY_CODE

SYS_ADMIN = "sys_admin"


def load_role_matrix(path: str | Path | None = None) -> dict:
    """Parse role_matrix.yml; the file is the seed for the roles table."""
    target = Path(path or settings.role_matrix_path)
    with target.open("r", encoding="utf-8") as handle:
        matrix = yaml.safe_load(handle)
    if not isinstance(matrix, dict) or "roles" not in matrix:
        raise ValueError(f"role matrix at {target} has no roles section")
    return matrix


def sync_roles(db: Session, matrix: dict) -> dict[str, Role]:
    """Upsert role templates from the matrix, keeping the table idempotent."""
    roles: dict[str, Role] = {}
    for code, spec in matrix["roles"].items():
        role = db.scalar(select(Role).where(Role.code == code))
        permissions = ",".join(sorted(spec.get("permissions", [])))
        if role is None:
            role = Role(id=new_id(), code=code, name=spec.get("name", code),
                        scope=spec.get("scope", "org"), permissions=permissions)
            db.add(role)
        else:
            role.name = spec.get("name", role.name)
            role.scope = spec.get("scope", role.scope)
            role.permissions = permissions
        roles[code] = role
    db.flush()
    return roles


def role_permissions(role: Role) -> set[str]:
    return {item for item in (role.permissions or "").split(",") if item}


def active_role_codes(db: Session, user: User) -> set[str]:
    rows = db.execute(
        select(Role.code)
        .join(UserRole, UserRole.role_id == Role.id)
        .where(UserRole.user_id == user.id, UserRole.deleted_at.is_(None))
    ).scalars()
    return set(rows)


def effective_permissions(db: Session, user: User) -> set[str]:
    """Union of the permissions carried by the active role assignments."""
    codes = active_role_codes(db, user)
    if not codes:
        return set()
    rows = db.execute(
        select(Role).where(Role.code.in_(codes), Role.deleted_at.is_(None))
    ).scalars()
    granted: set[str] = set()
    for role in rows:
        granted |= role_permissions(role)
    return granted


def active_sys_admin_count(db: Session, org_id: str) -> int:
    """Count enabled, non-deleted users holding sys_admin in the org."""
    stmt = (
        select(func.count(func.distinct(User.id)))
        .select_from(User)
        .join(UserRole, UserRole.user_id == User.id)
        .join(Role, Role.id == UserRole.role_id)
        .where(
            User.org_id == org_id,
            User.status == "active",
            User.deleted_at.is_(None),
            UserRole.deleted_at.is_(None),
            Role.code == SYS_ADMIN,
        )
    )
    return int(db.scalar(stmt) or 0)


def audit(db: Session, *, org_id: str, actor_id: str, action: str,
          target_type: str, target_id: str, payload: dict | None = None) -> AuditLog:
    row = AuditLog(id=new_id(), org_id=org_id, actor_id=actor_id, action=action,
                   target_type=target_type, target_id=target_id,
                   payload=json.dumps(payload or {}, sort_keys=True))
    db.add(row)
    return row


def get_user(db: Session, org_id: str, user_id: str) -> User:
    user = db.scalar(select(User).where(User.id == user_id,
                                       User.org_id == org_id,
                                       User.deleted_at.is_(None)))
    if user is None:
        raise IamError(404, "user_not_found", "No such user in this org")
    return user


def get_role(db: Session, role_code: str) -> Role:
    role = db.scalar(select(Role).where(Role.code == role_code, Role.deleted_at.is_(None)))
    if role is None:
        raise IamError(404, "role_not_found", "No such role")
    return role


def assign_role(db: Session, *, actor: User, principal: Principal,
                target_id: str, role_code: str) -> dict[str, str]:
    """Grant a role, enforcing self-assignment and step-up rules."""
    target = get_user(db, actor.org_id, target_id)
    role = get_role(db, role_code)
    fault = settings.fault

    # Rule 1: nobody may escalate their own account, even with iam.role.assign.
    if target.id == actor.id and fault != "self_assign_off":
        raise IamError(403, "self_assignment_forbidden",
                       "A user may not assign roles to their own account")

    # Rule 2: granting sys_admin to somebody else needs a fresh OTP step-up.
    if role.code == SYS_ADMIN and fault != "step_up_off":
        if not step_up_valid(principal):
            age = secondary_verification_age(principal)
            raise IamError(401, "step_up_required",
                           "A step-up verification inside the last 5 minutes is required",
                           max_age_seconds=settings.step_up_max_age_seconds,
                           observed_age_seconds=None if age is None else round(age, 1))

    existing = db.scalar(select(UserRole).where(UserRole.user_id == target.id,
                                                UserRole.role_id == role.id,
                                                UserRole.deleted_at.is_(None)))
    if existing is not None:
        return {"user_id": target.id, "role_code": role.code,
                "assignment_id": existing.id, "changed": "false"}

    row = UserRole(id=new_id(), org_id=actor.org_id, site_id=target.site_id,
                   user_id=target.id, role_id=role.id, created_by=actor.id)
    db.add(row)
    audit(db, org_id=actor.org_id, actor_id=actor.id, action="iam.role.assign",
          target_type="user", target_id=target.id,
          payload={"role_code": role.code, "assignment_id": row.id})
    db.commit()
    return {"user_id": target.id, "role_code": role.code,
            "assignment_id": row.id, "changed": "true"}


def revoke_role(db: Session, *, actor: User, principal: Principal,
                target_id: str, role_code: str) -> dict[str, str]:
    """Revoke a role; removing the last active admin is a 409, not a 403."""
    del principal  # revocation needs no step-up, only the permission itself
    target = get_user(db, actor.org_id, target_id)
    role = get_role(db, role_code)
    fault = settings.fault

    row = db.scalar(select(UserRole).where(UserRole.user_id == target.id,
                                           UserRole.role_id == role.id,
                                           UserRole.deleted_at.is_(None)))
    if row is None:
        raise IamError(404, "assignment_not_found", "The user does not hold this role")

    if role.code == SYS_ADMIN and fault != "last_admin_off":
        holding = target.status == "active"
        if holding and active_sys_admin_count(db, actor.org_id) <= 1:
            raise IamError(409, "last_sys_admin",
                           "Revoking the only active System Administrator would lock the org out")

    row.deleted_at = utcnow()
    audit(db, org_id=actor.org_id, actor_id=actor.id, action="iam.role.revoke",
          target_type="user", target_id=target.id,
          payload={"role_code": role.code, "assignment_id": row.id})
    db.commit()
    return {"user_id": target.id, "role_code": role.code, "revoked": "true"}


def set_user_status(db: Session, *, actor: User, target_id: str, status: str) -> dict[str, object]:
    """Activate or deactivate an employee; self-deactivation is forbidden."""
    target = get_user(db, actor.org_id, target_id)
    if status not in {"active", "disabled"}:
        raise IamError(422, "invalid_status", "status must be active or disabled")
    if target.id == actor.id and settings.fault != "self_deactivate_off":
        raise IamError(403, "self_deactivation_forbidden",
                       "A user may not deactivate their own account")
    target.status = status
    target.updated_at = utcnow()
    audit(db, org_id=actor.org_id, actor_id=actor.id, action="iam.user.status",
          target_type="user", target_id=target.id, payload={"status": status})
    db.commit()
    return {"user_id": target.id, "status": target.status}


def invite_user(db: Session, *, actor: User, principal: Principal, email: str,
                full_name: str, site_id: str,
                role_code: str | None = None) -> tuple[User, Invitation]:
    """Create an invited employee plus the invitation row (HTTP 201)."""
    if db.scalar(select(User).where(User.email == email)) is not None:
        raise IamError(409, "email_taken", "An account already exists for this email")
    from app.models import Site

    site = db.scalar(select(Site).where(Site.id == site_id, Site.org_id == actor.org_id,
                                        Site.deleted_at.is_(None)))
    if site is None:
        raise IamError(404, "site_not_found", "No such site in this org")
    user = User(id=new_id(), org_id=actor.org_id, site_id=site.id, email=email,
                full_name=full_name, status="invited", totp_enabled=False,
                created_by=actor.id)
    db.add(user)
    db.flush()
    invitation = Invitation(id=new_id(), org_id=actor.org_id, site_id=site.id,
                            email=email, invited_user_id=user.id, invited_by=actor.id)
    db.add(invitation)
    assigned: list[str] = []
    if role_code:
        role = get_role(db, role_code)
        if role.code == SYS_ADMIN and not step_up_valid(principal):
            raise IamError(401, "step_up_required", "Step-up is required to grant sys_admin")
        db.add(UserRole(id=new_id(), org_id=actor.org_id, site_id=site.id,
                        user_id=user.id, role_id=role.id, created_by=actor.id))
        assigned.append(role.code)
    audit(db, org_id=actor.org_id, actor_id=actor.id, action="iam.user.invite",
          target_type="user", target_id=user.id,
          payload={"email": email, "invitation_id": invitation.id, "roles": assigned})
    db.commit()
    return user, invitation


def matrix_mismatch(matrix: dict) -> dict[str, list[str]]:
    """Bidirectional diff between the sys_admin seed and the ALLOWED tuple."""
    seeded = set(matrix["roles"][SYS_ADMIN].get("permissions", []))
    return {
        "missing_from_matrix": sorted(set(ALLOWED) - seeded),
        "extra_in_matrix": sorted(seeded - set(ALLOWED)),
    }


def registry_modules(points: Iterable) -> dict[str, int]:
    counts: dict[str, int] = {}
    for point in points:
        counts[point.module] = counts.get(point.module, 0) + 1
    return counts
