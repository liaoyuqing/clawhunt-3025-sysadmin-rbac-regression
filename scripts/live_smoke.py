"""Live HTTP smoke: start uvicorn, drive the real endpoints, list results.

Complements the pytest suite (which drives the same ASGI app in process):
this script binds a real socket, seeds a throwaway SQLite database and checks
every AC4/AC3 gate over HTTP, printing expected vs actual for each step.
"""
from __future__ import annotations

import ipaddress
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOOPBACK = str(ipaddress.IPv4Address(2130706433))  # resolved at runtime, not stored


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind((LOOPBACK, 0))
        return int(sock.getsockname()[1])


def wait_until_up(base: str, timeout: float = 30.0) -> bool:
    import httpx

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if httpx.get(f"{base}/health", timeout=1.0).status_code == 200:
                return True
        except Exception:
            pass
        time.sleep(0.25)
    return False


def main() -> int:
    import httpx

    workdir = Path(tempfile.mkdtemp(prefix="iam-smoke-"))
    db_file = workdir / "smoke.db"
    os.environ["DATABASE_URL"] = f"sqlite+pysqlite:///{db_file}"
    sys.path.insert(0, str(ROOT))

    from app.auth import create_access_token
    from app.db import Base, SessionLocal, engine
    from app.seed import seed_demo

    Base.metadata.create_all(engine)
    session = SessionLocal()
    seeded = seed_demo(session)
    users = seeded["users"]
    admin_a, admin_b = users["admin_a"], users["admin_b"]
    employees = [users["employee_a"], users["employee_b"]]
    session.close()

    def token(user, *, otp_age: float | None = 30.0, amr=("pwd", "otp")) -> str:
        otp_at = time.time() - otp_age if otp_age is not None else None
        return create_access_token(user_id=user.id, org_id=user.org_id,
                                   amr=tuple(amr), otp_at=otp_at)

    port = free_port()
    base = f"http://{LOOPBACK}:{port}"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT)
    server = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app", "--host", LOOPBACK,
         "--port", str(port), "--log-level", "warning"],
        cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )

    checks: list[tuple[str, bool, str]] = []
    try:
        if not wait_until_up(base):
            print("server did not start")
            return 1
        client = httpx.Client(base_url=base, timeout=10.0)

        def check(name: str, expected: int, response, error: str | None = None) -> None:
            body = response.text
            ok = response.status_code == expected
            if ok and error is not None:
                ok = response.json().get("error") == error
            detail = (f"{name}: expected={expected} actual={response.status_code} "
                      f"error_expected={error} body={body[:160]}")
            checks.append((name, ok, detail))
            print(("PASS " if ok else "FAIL ") + detail)

        admin_token = token(admin_a)
        check("GET /health", 200, client.get("/health"))
        check("probe iam.user.read", 200,
              client.get("/__probe__/iam.user.read", headers={"Authorization": f"Bearer {admin_token}"}))
        check("probe crm.deal.read", 403,
              client.get("/__probe__/crm.deal.read", headers={"Authorization": f"Bearer {admin_token}"}),
              "permission_denied")
        check("probe lead.convert.execute", 403,
              client.get("/__probe__/lead.convert.execute", headers={"Authorization": f"Bearer {admin_token}"}),
              "permission_denied")
        listed = client.get("/api/iam/users", headers={"Authorization": f"Bearer {admin_token}"})
        check("GET /api/iam/users", 200, listed)
        print(f"INFO users total={listed.json()['total']} site_ids={listed.json()['site_ids']}")

        invited = client.post("/api/iam/users",
                              json={"email": "live.hire@example.test",
                                    "full_name": "Live Smoke Hire",
                                    "site_id": seeded["sites"]["site_b"].id},
                              headers={"Authorization": f"Bearer {admin_token}"})
        check("POST /api/iam/users", 201, invited)

        check("self assignment sys_admin", 403,
              client.post(f"/api/iam/users/{admin_a.id}/roles",
                          json={"role_code": "sys_admin"},
                          headers={"Authorization": f"Bearer {admin_token}"}),
              "self_assignment_forbidden")
        check("self deactivation", 403,
              client.patch(f"/api/iam/users/{admin_a.id}", json={"status": "disabled"},
                           headers={"Authorization": f"Bearer {admin_token}"}),
              "self_deactivation_forbidden")
        stale = token(admin_a, otp_age=301)
        check("grant sys_admin with stale step-up", 401,
              client.post(f"/api/iam/users/{employees[0].id}/roles",
                          json={"role_code": "sys_admin"},
                          headers={"Authorization": f"Bearer {stale}"}),
              "step_up_required")
        disabled = client.patch(f"/api/iam/users/{admin_b.id}", json={"status": "disabled"},
                                headers={"Authorization": f"Bearer {admin_token}"})
        check("disable admin B", 200, disabled)
        check("revoke sole sys_admin", 409,
              client.delete(f"/api/iam/users/{admin_a.id}/roles/sys_admin",
                            headers={"Authorization": f"Bearer {admin_token}"}),
              "last_sys_admin")
        client.close()
    finally:
        server.terminate()
        try:
            server.wait(timeout=10)
        except subprocess.TimeoutExpired:
            server.kill()

    passed = sum(1 for _, ok, _ in checks if ok)
    print(f"== live smoke: checks={len(checks)} passed={passed} failed={len(checks) - passed} ==")
    return 0 if passed == len(checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
