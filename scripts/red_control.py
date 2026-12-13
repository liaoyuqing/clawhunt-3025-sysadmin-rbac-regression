"""Red-control (mutation) run: prove the suite can actually fail.

A security regression suite that only ever runs green proves nothing. This
script injects one deliberate defect at a time through IAM_FAULT and checks
that the matching tests turn red, then restores the clean state.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

FAULTS = (
    {
        "fault": "self_assign_off",
        "tests": ["test_self_assignment_forbidden"],
        "removes": "the self-assignment guard (AC3)",
    },
    {
        "fault": "self_deactivate_off",
        "tests": ["test_self_deactivation_forbidden"],
        "removes": "the self-deactivation guard (AC3)",
    },
    {
        "fault": "step_up_off",
        "tests": [
            "test_stale_step_up_returns_401",
            "test_missing_otp_claim_returns_401",
            "test_step_up_window_expires_with_frozen_clock",
        ],
        "removes": "the 5 minute step-up window (AC4)",
    },
    {
        "fault": "last_admin_off",
        "tests": ["test_revoke_sole_sys_admin_returns_409"],
        "removes": "the sole-administrator 409 guard (AC4)",
    },
    {
        "fault": "grant_all_permissions",
        "tests": ["test_generated_denied_probe_returns_403"],
        "removes": "the permission check for every denied point (AC1/AC2)",
    },
    {
        "fault": "registry_drop",
        "tests": [
            "test_registry_shape_matches_contract",
            "test_ac1_case_count_is_thirty_eight",
        ],
        "removes": "one business point from the registry, shrinking coverage",
    },
)

SUMMARY = re.compile(r"(\d+) failed")


def run_pytest(args: list[str], fault: str | None) -> tuple[int, str]:
    env = dict(os.environ)
    env.pop("IAM_FAULT", None)
    if fault:
        env["IAM_FAULT"] = fault
    env["PYTHONPATH"] = str(ROOT)
    command = [sys.executable, "-m", "pytest", "-q", *args]
    completed = subprocess.run(command, cwd=ROOT, env=env, capture_output=True,
                               text=True, encoding="utf-8", errors="replace")
    return completed.returncode, completed.stdout + completed.stderr


def failed_count(output: str) -> int:
    matches = SUMMARY.findall(output)
    return int(matches[-1]) if matches else 0


def main() -> int:
    print("== clean baseline ==")
    code, output = run_pytest([], None)
    base_failed = failed_count(output)
    print(f"fault=- exit={code} failed={base_failed}")
    if code != 0 or base_failed:
        print("BASELINE_NOT_GREEN")
        return 1

    print("== injected defects ==")
    undetected: list[str] = []
    for case in FAULTS:
        selectors = [f"tests/test_role_sys_admin.py::{name}" for name in case["tests"]]
        code, output = run_pytest(selectors, case["fault"])
        detected = code != 0 and failed_count(output) > 0
        status = "DETECTED" if detected else "MISSED"
        print(f"fault={case['fault']:<22} exit={code} "
              f"failed={failed_count(output)} {status} removes={case['removes']}")
        if not detected:
            undetected.append(case["fault"])

    print(f"== summary: defects={len(FAULTS)} detected={len(FAULTS) - len(undetected)} "
          f"missed={len(undetected)} ==")
    if undetected:
        print("UNDETECTED=" + ",".join(undetected))
        return 1
    print("RED_CONTROL_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
