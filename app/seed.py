"""Seed the fictional org used by the regression suite and local demos."""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth import create_access_token
from app.models import Org, Site, User, UserRole, new_id
from app.services import SYS_ADMIN, load_role_matrix, sync_roles


def seed_demo(db: Session, matrix_path: str | None = None) -> dict[str, object]:
    """Create one fictional group, two clubs, two admins and two employees."""
    if db.scalar(select(Org)) is not None:
        raise RuntimeError("Database is not empty; refusing to seed twice")
    matrix = load_role_matrix(matrix_path)
    roles = sync_roles(db, matrix)
    org = Org(id=new_id(), name="Fictional Group")
    db.add(org)
    db.flush()
    site_a = Site(id=new_id(), org_id=org.id, code="site_a", name="Club A")
    site_b = Site(id=new_id(), org_id=org.id, code="site_b", name="Club B")
    db.add_all([site_a, site_b])
    db.flush()
    admin_a = User(id=new_id(), org_id=org.id, site_id=site_a.id,
                   email="admin.a@example.test", full_name="System Admin Tester A",
                   status="active", totp_enabled=True)
    admin_b = User(id=new_id(), org_id=org.id, site_id=site_b.id,
                   email="admin.b@example.test", full_name="System Admin Tester B",
                   status="active", totp_enabled=True)
    emp_a = User(id=new_id(), org_id=org.id, site_id=site_a.id,
                 email="employee.a@example.test", full_name="Employee A",
                 status="active", totp_enabled=True)
    emp_b = User(id=new_id(), org_id=org.id, site_id=site_b.id,
                 email="employee.b@example.test", full_name="Employee B",
                 status="active", totp_enabled=True)
    db.add_all([admin_a, admin_b, emp_a, emp_b])
    db.flush()
    for admin in (admin_a, admin_b):
        db.add(UserRole(id=new_id(), org_id=org.id, site_id=admin.site_id,
                        user_id=admin.id, role_id=roles[SYS_ADMIN].id,
                        created_by=admin.id))
    db.commit()
    return {
        "org": org,
        "sites": {"site_a": site_a, "site_b": site_b},
        "users": {"admin_a": admin_a, "admin_b": admin_b,
                  "employee_a": emp_a, "employee_b": emp_b},
        "token_admin_a": create_access_token(user_id=admin_a.id, org_id=org.id),
    }
