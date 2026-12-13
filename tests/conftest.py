"""Fixtures: one fictional group, two clubs, two admins and two employees."""
from __future__ import annotations

import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.auth import create_access_token  # noqa: E402
from app.db import Base, get_db  # noqa: E402
from app.main import create_app  # noqa: E402
from app.models import Org, Site, User, UserRole, new_id  # noqa: E402
from app.services import SYS_ADMIN, load_role_matrix, sync_roles  # noqa: E402


@pytest.fixture()
def db(tmp_path):
    """Fresh SQLite file per test keeps every scenario independent."""
    url = f"sqlite+pysqlite:///{tmp_path / 'regression.db'}"
    engine = create_engine(url, connect_args={"check_same_thread": False}, future=True)
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False, future=True)
    session = factory()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


@pytest.fixture()
def client(db):
    app = create_app()

    def _override():
        yield db

    app.dependency_overrides[get_db] = _override
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def world(db):
    matrix = load_role_matrix(ROOT / "role_matrix.yml")
    roles = sync_roles(db, matrix)
    org = Org(id=new_id(), name="Fictional Group")
    db.add(org)
    db.flush()
    site_a = Site(id=new_id(), org_id=org.id, code="site_a", name="Club A")
    site_b = Site(id=new_id(), org_id=org.id, code="site_b", name="Club B")
    db.add_all([site_a, site_b])
    db.flush()
    users = {
        "admin_a": User(id=new_id(), org_id=org.id, site_id=site_a.id,
                        email="admin.a@example.test", full_name="System Admin Tester A",
                        status="active", totp_enabled=True),
        "admin_b": User(id=new_id(), org_id=org.id, site_id=site_b.id,
                        email="admin.b@example.test", full_name="System Admin Tester B",
                        status="active", totp_enabled=True),
        "employee_a": User(id=new_id(), org_id=org.id, site_id=site_a.id,
                           email="employee.a@example.test", full_name="Employee A",
                           status="active", totp_enabled=True),
        "employee_b": User(id=new_id(), org_id=org.id, site_id=site_b.id,
                           email="employee.b@example.test", full_name="Employee B",
                           status="active", totp_enabled=True),
    }
    db.add_all(list(users.values()))
    db.flush()
    for key in ("admin_a", "admin_b"):
        user = users[key]
        db.add(UserRole(id=new_id(), org_id=org.id, site_id=user.site_id,
                        user_id=user.id, role_id=roles[SYS_ADMIN].id, created_by=user.id))
    db.commit()
    return SimpleNamespace(org=org, sites={"site_a": site_a, "site_b": site_b},
                           users=users, roles=roles, matrix=matrix)


@pytest.fixture()
def tokens(world):
    """Issue tokens from the seeded users; otp_age is in seconds."""

    def issue(key: str, *, amr: tuple[str, ...] = ("pwd", "otp"),
              otp_age: float | None = 30.0) -> str:
        user = world.users[key]
        otp_at = time.time() - otp_age if otp_age is not None else None
        return create_access_token(user_id=user.id, org_id=world.org.id,
                                   amr=amr, otp_at=otp_at)

    return issue


def pytest_collection_modifyitems(config, items):
    """Record collection shape so the suite can assert its own case count."""
    config._collected_nodeids = [item.nodeid for item in items]
    config._ac1_nodeids = [item.nodeid for item in items
                           if item.get_closest_marker("ac1")]
