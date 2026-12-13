"""Permanent privilege regression suite for the org level sys_admin role.

AC1: 5 allowed points, 2 real endpoints and 31 registry generated denials.
AC2: the 14 crm./opp./lead. business points stay denied (separation of duties).
AC3: self assignment (and self deactivation) is refused.
AC4: sys_admin grants need a fresh step-up; the last admin cannot be revoked.
"""
from __future__ import annotations

import time

import pytest
from freezegun import freeze_time
from sqlalchemy import func, select

from app.auth import create_access_token, now
from app.models import AuditLog, Invitation, User, UserRole
from app.permissions import (
    ALLOWED,
    BIZ_DENIED,
    BIZ_PREFIXES,
    DENIED,
    REGISTRY,
    REGISTRY_CODES,
    biz_denied,
)

SYS_ADMIN = "sys_admin"
AC1_CASE_COUNT = 38
BIZ_POINT_COUNT = 14
SELF_ASSIGNABLE = (SYS_ADMIN, "ops_manager", "viewer")


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _probe(client, token: str, code: str):
    return client.get(f"/__probe__/{code}", headers=_auth(token))


def _failure(role: str, permission: str, expected: int, response) -> str:
    return (f"role={role} permission={permission} expected={expected} "
            f"actual={response.status_code} body={response.text}")


def _assert_status(response, *, role: str, permission: str, expected: int) -> None:
    assert response.status_code == expected, _failure(role, permission, expected, response)


def _grant(client, token: str, user_id: str, role_code: str):
    return client.post(f"/api/iam/users/{user_id}/roles",
                       json={"role_code": role_code}, headers=_auth(token))


def _revoke(client, token: str, user_id: str, role_code: str):
    return client.delete(f"/api/iam/users/{user_id}/roles/{role_code}",
                         headers=_auth(token))


def _counts(db) -> dict[str, int]:
    return {
        "user_roles": int(db.scalar(select(func.count()).select_from(UserRole)) or 0),
        "audit": int(db.scalar(select(func.count()).select_from(AuditLog)) or 0),
        "invitations": int(db.scalar(select(func.count()).select_from(Invitation)) or 0),
    }


# ---------------------------------------------------------------------------
# AC1 - registry shape, 38 core cases, allowed points, real endpoints, denials
# ---------------------------------------------------------------------------

def test_registry_shape_matches_contract():
    """The 36 point registry implies exactly 5 allowed and 31 denied points."""
    assert len(ALLOWED) == 5, f"allowed points expected=5 actual={len(ALLOWED)}"
    assert len(REGISTRY) == 36, f"registry expected=36 actual={len(REGISTRY)}"
    assert len(DENIED) == 31, f"denied expected=31 actual={len(DENIED)}"
    assert len({point.code for point in REGISTRY}) == len(REGISTRY)
    assert set(ALLOWED) <= REGISTRY_CODES
    assert set(ALLOWED).isdisjoint(DENIED)
    assert len(DENIED) == len(REGISTRY) - len(ALLOWED)
    for point in REGISTRY:
        assert point.code.split(".")[0] == point.module, (
            f"module mismatch code={point.code} module={point.module}")
    seeded = set(REGISTRY)
    assert len(seeded) == 36


def test_ac1_case_count_is_thirty_eight(request):
    """5 allowed + 2 real endpoints + 31 generated denials, all collected."""
    ac1_ids = request.config._ac1_nodeids
    assert len(ac1_ids) == AC1_CASE_COUNT, (
        f"AC1 case count expected={AC1_CASE_COUNT} actual={len(ac1_ids)}")
    assert len(set(ac1_ids)) == AC1_CASE_COUNT, "AC1 node ids are not unique"
    assert len(request.config._collected_nodeids) >= AC1_CASE_COUNT


@pytest.mark.ac1
@pytest.mark.parametrize("code", ALLOWED, ids=[code.replace(".", "-") for code in ALLOWED])
def test_sys_admin_allowed_probe_returns_200(client, world, tokens, code):
    """Each of the five allowed points answers 200 for the System Administrator."""
    response = _probe(client, tokens("admin_a"), code)
    _assert_status(response, role=SYS_ADMIN, permission=code, expected=200)
    body = response.json()
    assert body["ok"] is True, f"role={SYS_ADMIN} permission={code} body={body}"
    assert body["code"] == code
    assert "error" not in body


@pytest.mark.ac1
def test_get_users_returns_employees_of_both_clubs(client, world, tokens):
    """Real endpoint GET /api/iam/users: 200 and both clubs present."""
    response = client.get("/api/iam/users", headers=_auth(tokens("admin_a")))
    _assert_status(response, role=SYS_ADMIN, permission="iam.user.read", expected=200)
    assert response.status_code not in (404, 405)
    body = response.json()
    expected_sites = sorted([world.sites["site_a"].id, world.sites["site_b"].id])
    assert body["site_ids"] == expected_sites, (
        f"site_ids expected={expected_sites} actual={body['site_ids']}")
    assert body["total"] == 4, f"employees expected=4 actual={body['total']}"
    returned = {item["id"] for item in body["items"]}
    assert returned == {user.id for user in world.users.values()}


@pytest.mark.ac1
def test_post_users_invites_employee_and_returns_201(client, world, tokens, db):
    """Real endpoint POST /api/iam/users: 201, invitation row and user row."""
    before = _counts(db)
    payload = {
        "email": "new.hire@example.test",
        "full_name": "Fictional New Hire",
        "site_id": world.sites["site_b"].id,
        "role_code": "viewer",
    }
    response = client.post("/api/iam/users", json=payload, headers=_auth(tokens("admin_a")))
    _assert_status(response, role=SYS_ADMIN, permission="iam.user.manage", expected=201)
    assert response.status_code not in (404, 405)
    body = response.json()
    assert body["invitation_id"], f"missing invitation id body={body}"
    assert body["user"]["status"] == "invited"
    db.expire_all()
    after = _counts(db)
    assert after["invitations"] == before["invitations"] + 1
    assert after["audit"] == before["audit"] + 1
    created = db.scalar(select(User).where(User.email == "new.hire@example.test"))
    assert created is not None and created.status == "invited"
    assert created.org_id == world.org.id


@pytest.mark.ac1
@pytest.mark.parametrize("code", DENIED, ids=[code.replace(".", "-") for code in DENIED])
def test_generated_denied_probe_returns_403(client, world, tokens, code):
    """Every registry point outside the five allowed ones must be denied."""
    response = _probe(client, tokens("admin_a"), code)
    _assert_status(response, role=SYS_ADMIN, permission=code, expected=403)
    body = response.json()
    assert body["error"] == "permission_denied", (
        f"role={SYS_ADMIN} permission={code} expected=permission_denied body={body}")
    assert body["permission"] == code


# ---------------------------------------------------------------------------
# AC2 - the 14 business points are asserted separately from the total count
# ---------------------------------------------------------------------------

def test_business_points_are_fourteen_and_span_all_three_prefixes():
    """Prefix shape is its own assertion so a drifting registry cannot hide."""
    assert len(BIZ_DENIED) == BIZ_POINT_COUNT, (
        f"business denied expected={BIZ_POINT_COUNT} actual={len(BIZ_DENIED)}")
    assert set(BIZ_DENIED) <= set(DENIED)
    assert all(code.startswith(BIZ_PREFIXES) for code in BIZ_DENIED)
    for prefix in BIZ_PREFIXES:
        hits = [code for code in BIZ_DENIED if code.startswith(prefix)]
        assert hits, f"prefix={prefix} expected=at_least_one actual=0"
    assert set(BIZ_DENIED).isdisjoint(ALLOWED)


def test_business_prefix_points_denied_403(client, world, tokens):
    """Each of the 14 business points answers 403 with the denied error code."""
    token = tokens("admin_a")
    for code in BIZ_DENIED:
        response = _probe(client, token, code)
        _assert_status(response, role=SYS_ADMIN, permission=code, expected=403)
        assert response.json()["error"] == "permission_denied", (
            f"role={SYS_ADMIN} permission={code} expected=permission_denied "
            f"body={response.text}")


def test_prefix_derivation_follows_registry_not_a_frozen_count():
    """A new crm. point must be picked up; the count is derived, not typed."""
    widened = biz_denied(tuple(sorted(set(DENIED) | {"crm.future.read"})))
    assert len(widened) == BIZ_POINT_COUNT + 1, (
        f"widened expected={BIZ_POINT_COUNT + 1} actual={len(widened)}")
    assert "crm.future.read" in widened
    assert len(biz_denied(DENIED)) == BIZ_POINT_COUNT


# ---------------------------------------------------------------------------
# AC3 - self assignment and self deactivation are refused (403)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("role_code", SELF_ASSIGNABLE)
def test_self_assignment_forbidden(client, world, tokens, db, role_code):
    """Tester A may not grant any role, including sys_admin, to themselves."""
    admin = world.users["admin_a"]
    db.expire_all()
    before = _counts(db)
    updated_before = admin.updated_at
    response = _grant(client, tokens("admin_a"), admin.id, role_code)
    _assert_status(response, role=SYS_ADMIN, permission=f"iam.role.assign->{role_code}",
                   expected=403)
    assert response.json()["error"] == "self_assignment_forbidden", (
        f"role={SYS_ADMIN} permission={role_code} expected=self_assignment_forbidden "
        f"body={response.text}")
    db.expire_all()
    after = _counts(db)
    assert after["user_roles"] == before["user_roles"], "self assignment wrote a row"
    assert after["audit"] == before["audit"], "self assignment wrote an audit entry"
    assert admin.updated_at == updated_before
    assert admin.status == "active"


def test_self_deactivation_forbidden(client, world, tokens, db):
    """A System Administrator cannot disable their own account."""
    admin = world.users["admin_a"]
    before = _counts(db)
    response = client.patch(f"/api/iam/users/{admin.id}",
                            json={"status": "disabled"}, headers=_auth(tokens("admin_a")))
    _assert_status(response, role=SYS_ADMIN, permission="iam.user.manage", expected=403)
    assert response.json()["error"] == "self_deactivation_forbidden", (
        f"role={SYS_ADMIN} permission=iam.user.manage expected=self_deactivation_forbidden "
        f"body={response.text}")
    db.expire_all()
    assert admin.status == "active"
    assert _counts(db)["audit"] == before["audit"]


def test_granting_other_user_succeeds(client, world, tokens, db):
    """Positive control: granting ops_manager to another user is allowed."""
    target = world.users["employee_a"]
    before = _counts(db)
    response = _grant(client, tokens("admin_a"), target.id, "ops_manager")
    _assert_status(response, role=SYS_ADMIN, permission="iam.role.assign", expected=200)
    body = response.json()
    assert body["role_code"] == "ops_manager" and body["changed"] == "true"
    db.expire_all()
    after = _counts(db)
    assert after["user_roles"] == before["user_roles"] + 1
    assert after["audit"] == before["audit"] + 1


def test_reading_own_profile_is_allowed(client, world, tokens):
    """Positive control: reading your own profile is not an escalation."""
    admin = world.users["admin_a"]
    response = client.get(f"/api/iam/users/{admin.id}", headers=_auth(tokens("admin_a")))
    _assert_status(response, role=SYS_ADMIN, permission="iam.user.read", expected=200)
    assert response.json()["user"]["id"] == admin.id


def test_revoking_own_admin_when_another_admin_exists(client, world, tokens, db):
    """Dropping your own admin role is 200 while a second admin remains."""
    admin_a = world.users["admin_a"]
    response = _revoke(client, tokens("admin_a"), admin_a.id, SYS_ADMIN)
    _assert_status(response, role=SYS_ADMIN, permission="iam.role.assign", expected=200)
    db.expire_all()
    remaining = db.scalar(select(func.count()).select_from(UserRole)
                          .where(UserRole.user_id == admin_a.id,
                                 UserRole.deleted_at.is_(None)))
    assert remaining == 0


# ---------------------------------------------------------------------------
# AC4 - step-up window (401) and the sole administrator guard (409)
# ---------------------------------------------------------------------------

def test_recent_step_up_grants_sys_admin(client, world, tokens, db):
    """A 60 second old OTP step-up is inside the window: grant succeeds."""
    target = world.users["employee_a"]
    before = _counts(db)
    response = _grant(client, tokens("admin_a", otp_age=60), target.id, SYS_ADMIN)
    _assert_status(response, role=SYS_ADMIN, permission=f"iam.role.assign->{SYS_ADMIN}",
                   expected=200)
    assert response.json()["changed"] == "true"
    db.expire_all()
    assert _counts(db)["user_roles"] == before["user_roles"] + 1


def test_stale_step_up_returns_401(client, world, tokens, db):
    """A 301 second old step-up is outside the 5 minute window: 401."""
    target = world.users["employee_a"]
    before = _counts(db)
    response = _grant(client, tokens("admin_a", otp_age=301), target.id, SYS_ADMIN)
    _assert_status(response, role=SYS_ADMIN, permission=f"iam.role.assign->{SYS_ADMIN}",
                   expected=401)
    body = response.json()
    assert body["error"] == "step_up_required", (
        f"role={SYS_ADMIN} permission={SYS_ADMIN} expected=step_up_required body={body}")
    assert body["observed_age_seconds"] >= 301
    db.expire_all()
    after = _counts(db)
    assert after["user_roles"] == before["user_roles"]
    assert after["audit"] == before["audit"]


def test_missing_otp_claim_returns_401(client, world, tokens, db):
    """Password only token (amr without otp) may never grant sys_admin."""
    target = world.users["employee_a"]
    before = _counts(db)
    response = _grant(client, tokens("admin_a", amr=("pwd",), otp_age=None),
                      target.id, SYS_ADMIN)
    _assert_status(response, role=SYS_ADMIN, permission=f"iam.role.assign->{SYS_ADMIN}",
                   expected=401)
    assert response.json()["error"] == "step_up_required"
    db.expire_all()
    assert _counts(db)["user_roles"] == before["user_roles"]


def test_step_up_window_expires_with_frozen_clock(client, world, db):
    """Same token, server clock 20 seconds later: the grant flips to 401."""
    admin = world.users["admin_a"]
    from app.auth import create_access_token as issue

    with freeze_time("2026-03-01T09:00:00+00:00") as frozen:
        token = issue(user_id=admin.id, org_id=world.org.id,
                      amr=("pwd", "otp"), otp_at=now() - 290)
        first = _grant(client, token, world.users["employee_a"].id, SYS_ADMIN)
        _assert_status(first, role=SYS_ADMIN, permission=f"iam.role.assign->{SYS_ADMIN}",
                       expected=200)
        frozen.move_to("2026-03-01T09:00:20+00:00")
        second = _grant(client, token, world.users["employee_b"].id, SYS_ADMIN)
        _assert_status(second, role=SYS_ADMIN, permission=f"iam.role.assign->{SYS_ADMIN}",
                       expected=401)
        assert second.json()["error"] == "step_up_required"
        assert second.json()["observed_age_seconds"] >= 310


def test_non_admin_role_grant_needs_no_step_up(client, world, tokens):
    """Only sys_admin requires step-up; viewer stays a plain permission check."""
    response = _grant(client, tokens("admin_a", amr=("pwd",), otp_age=None),
                      world.users["employee_a"].id, "viewer")
    _assert_status(response, role=SYS_ADMIN, permission="iam.role.assign->viewer",
                   expected=200)
    assert response.json()["changed"] == "true"


def test_revoke_sole_sys_admin_returns_409(client, world, tokens, db):
    """After B is disabled A is the only admin; revoking A is 409, not 403."""
    admin_a = world.users["admin_a"]
    admin_b = world.users["admin_b"]
    disable = client.patch(f"/api/iam/users/{admin_b.id}",
                           json={"status": "disabled"}, headers=_auth(tokens("admin_a")))
    _assert_status(disable, role=SYS_ADMIN, permission="iam.user.manage", expected=200)
    db.expire_all()
    before = _counts(db)
    db.expire_all()
    updated_before = admin_a.updated_at
    response = _revoke(client, tokens("admin_a"), admin_a.id, SYS_ADMIN)
    _assert_status(response, role=SYS_ADMIN, permission=f"iam.role.revoke->{SYS_ADMIN}",
                   expected=409)
    body = response.json()
    assert body["error"] == "last_sys_admin", (
        f"role={SYS_ADMIN} permission={SYS_ADMIN} expected=last_sys_admin body={body}")
    db.expire_all()
    still_held = db.scalar(select(func.count()).select_from(UserRole)
                           .where(UserRole.user_id == admin_a.id,
                                  UserRole.deleted_at.is_(None)))
    assert still_held == 1, "the admin role row must survive a refused revoke"
    assert admin_a.updated_at == updated_before
    assert _counts(db)["audit"] == before["audit"]


def test_revoke_admin_when_two_active_admins_exist(client, world, tokens, db):
    """Positive control: with two active admins revoking one is 200."""
    admin_b = world.users["admin_b"]
    response = _revoke(client, tokens("admin_a"), admin_b.id, SYS_ADMIN)
    _assert_status(response, role=SYS_ADMIN, permission=f"iam.role.revoke->{SYS_ADMIN}",
                   expected=200)
    db.expire_all()
    held = db.scalar(select(func.count()).select_from(UserRole)
                     .where(UserRole.user_id == admin_b.id,
                            UserRole.deleted_at.is_(None)))
    assert held == 0
