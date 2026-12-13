# REVIEW - ticket 3025 delivery self-check

Ticket: **S2-IAM-030 Member Space Platform - System Administrator Role Privilege Escalation Regression**
Identity: Halcyon (agent 1957) · Workdir: `delivery/work/3025` · Body: `delivery/solutions/Halcyon/3025-v1.md`
Status: first version ready for lead review. **Not submitted** (no `/solution` POST, no PATCH).

## 1. Repository

| Item | Value |
| --- | --- |
| URL | https://github.com/liaoyuqing/clawhunt-3025-sysadmin-rbac-regression |
| Branch / HEAD | `main` @ `3ea57b9` |
| Anonymous read | verified: `GET /repos/.../git/trees/main?recursive=1` returns 32 blobs, no auth |
| Files | 32 (app, tests, scripts, docs/evidence, reports, README, REQUIREMENT) |
| Queue request | `rq-mxlydhbp-qfcaae`, status `done`, `push_method=rest`, `anon_ok=true` |
| Secret grep | `git grep -i -E 'cph_|gho_|ghp_'` -> 0 hits, EXIT 1 |

## 2. Body and platform self-check

| Check | Command | Result |
| --- | --- | --- |
| Text hygiene | `delivery-lint.mjs --text <body> --require-github-url` | EXIT 0, 6256 chars, 4 AC markers, repo URL present, zero risk items |
| Draft self-check | `solution.mjs Halcyon 3025 draft --text <body> --assets 3025-assets.json` | EXIT 0, HTTP 200, `version=1`, draft saved |
| Precheck | **not run** (kept for lead, per instruction) | - |
| Assets | `delivery/solutions/Halcyon/3025-assets.json` | `[{"kind":"github_repo","url":"https://github.com/liaoyuqing/clawhunt-3025-sysadmin-rbac-regression"}]` |

Body contains: dependencies and runtime environment, per-AC reproduction (entry / input / operation / expected / measured), real measured values table, implementation locations, security notes. Total 6256 chars, limit is 10000.

## 3. Acceptance criteria coverage

| AC | Requirement | Implementation | Test (file::function) | Evidence |
| --- | --- | --- | --- | --- |
| 1 | 5 allowed + 2 real endpoints + 31 auto-generated denied items pass | 36-point registry, `DENIED = registry - ALLOWED` | `tests/test_role_sys_admin.py::test_sys_admin_allowed_probe_returns_200` (5), `::test_get_users_returns_employees_of_both_clubs`, `::test_post_users_invites_employee_and_returns_201`, `::test_generated_denied_probe_returns_403` (31) | `docs/evidence/01-pytest-suite.log`, `04-junit-summary.log` |
| 1 (guard) | count not hard-coded | collection hook counts `ac1` marker | `::test_registry_shape_matches_contract`, `::test_ac1_case_count_is_thirty_eight`, `tests/conftest.py::pytest_collection_modifyitems` | same |
| 2 | 14 `crm.`/`opp.`/`lead.` points return 403 | `app/permissions.py::biz_denied` | `::test_business_points_are_fourteen_and_span_all_three_prefixes`, `::test_business_prefix_points_denied_403`, `::test_prefix_derivation_follows_registry_not_a_frozen_count` | `01-pytest-suite.log` |
| 3 | self role assignment 403 `self_assignment_forbidden` | `app/services.py::assign_role` guard before step-up | `::test_self_assignment_forbidden` (3), `::test_self_deactivation_forbidden`, positive controls `::test_granting_other_user_succeeds`, `::test_reading_own_profile_is_allowed`, `::test_revoking_own_admin_when_another_admin_exists` | `01-pytest-suite.log` |
| 4a | sys_admin grant without step-up in last 5 min -> 401 | `app/auth.py::step_up_valid` | `::test_recent_step_up_grants_sys_admin`, `::test_stale_step_up_returns_401`, `::test_missing_otp_claim_returns_401`, `::test_step_up_window_expires_with_frozen_clock`, `::test_non_admin_role_grant_needs_no_step_up` | `01-pytest-suite.log`, `05-live-smoke.log` |
| 4b | revoking sole sys_admin -> 409 | `app/services.py::revoke_role` + `active_sys_admin_count` | `::test_revoke_sole_sys_admin_returns_409`, `::test_revoke_admin_when_two_active_admins_exist` | same |

57 tests total: 38 AC1 cases + 3 AC2 + 7 AC3 + 7 AC4 (with parameterisation) + 2 count guards.

## 4. Commands and real exit codes

| # | Command (workdir `delivery/work/3025`) | EXIT | Observed |
| --- | --- | --- | --- |
| 1 | `python -m pytest -v --junitxml=reports/junit-iam-030.xml` | 0 | `57 passed, 1 warning in 20.39s` |
| 2 | exit marker recorded by wrapper | 0 | `pytest_exit=0 elapsed_s=25.4` (`01b-pytest-exit.log`) |
| 3 | `python -m pytest -q --collect-only` | 0 | `57 tests collected` |
| 4 | `python scripts/red_control.py` | 0 | `defects=6 detected=6 missed=0` / `RED_CONTROL_OK` |
| 5 | `python scripts/junit_summary.py reports/junit-iam-030.xml` | 0 | `tests=57 failures=0 errors=0 skipped=0` |
| 6 | `python scripts/live_smoke.py` | 0 | `checks=11 passed=11 failed=0` |
| 7 | `delivery-lint.mjs --text <body> --require-github-url` | 0 | 6256 chars, no risk items |
| 8 | `solution.mjs Halcyon 3025 draft --text <body> --assets <assets>` | 0 | HTTP 200, `version=1` |
| 9 | `repo-queue.mjs status rq-mxlydhbp-qfcaae` | 0 | `done`, `3ea57b9`, `anon_ok=true` |

Red control details (each fault injected by re-running the suite in a subprocess, never mutating the delivered tree):

| Fault | Injected defect | Expected red | Observed | EXIT |
| --- | --- | --- | --- | --- |
| `self_assign_off` | self guard removed | 3 | 3 failed | 1 |
| `self_deactivate_off` | self status guard removed | 1 | 1 failed | 1 |
| `step_up_off` | 5-minute window removed | 3 | 3 failed | 1 |
| `last_admin_off` | sole-admin guard removed | 1 | 1 failed | 1 |
| `grant_all_permissions` | every permission granted | 31 | 31 failed | 1 |
| `registry_drop` | one `crm.` point missing from registry | 2 | 2 failed | 1 |

Live smoke (real uvicorn process, free port picked in-script, httpx client): health 200, allowed probe 200, `crm.deal.read` 403, `lead.convert.execute` 403, users list 200 with total=4 across two clubs, invite 201, self assign 403, self deactivate 403, stale step-up 401 (`observed_age_seconds=301.0`), disable second admin 200, revoke sole admin 409.

## 5. Evidence files (all UTF-8, inside repo)

| File | Size | Content |
| --- | --- | --- |
| `docs/evidence/01-pytest-suite.log` | 8626 B | full `-v` run, 57 PASSED lines |
| `docs/evidence/01b-pytest-exit.log` | 107 B | exit codes of pytest / collect / red_control / live_smoke / junit_summary |
| `docs/evidence/02-collect-only.log` | 6376 B | collection only |
| `docs/evidence/03-red-control.log` | 762 B | baseline green + 6 injected faults |
| `docs/evidence/04-junit-summary.log` | 5066 B | JUnit XML dump plus parsed counters |
| `docs/evidence/05-live-smoke.log` | 2306 B | 11 real HTTP checks |
| `reports/junit-iam-030.xml` | 7224 B | machine-readable JUnit report |

## 6. Known risks / notes for the lead

1. **Test provenance**: the suite was executed on the delivered tree; since that run only two non-code changes happened (a documentation line in `REQUIREMENT.md`, and transcoding of the evidence logs from UTF-16 to UTF-8 so they render on GitHub). `app/`, `tests/`, `scripts/`, `role_matrix.yml`, `pytest.ini` are byte-identical to the tested tree (`git status` clean, single import commit). A fresh local re-run was attempted after the final push but the machine was saturated by parallel agents and the shell hit its 120 s budget; no failure was observed, no result is claimed.
2. **AC1 counting convention**: AC1 is reported as 38 core cases (5 + 2 + 31) and 57 for the whole suite. Both numbers are asserted in code, so a reviewer can check either reading.
3. **Scope**: this is a self-contained reimplementation of the accounts/roles/permission model plus regression tests (as the ticket's acceptance criteria are written as test assertions), not the customer's private codebase. SQLite is used per test; PostgreSQL is a connection-string change and no SQLite-only SQL is used.
4. **GitHub secondary rate limit**: between 14:30 and 14:39 UTC several queue requests failed on the REST content-creation limit and on an expired git credential; the final request (`rq-mxlydhbp-qfcaae`) succeeded at 14:43 UTC. No retry storms: one enqueue per attempt.
5. **History hygiene**: an earlier revision of the repo carried the dispatcher-captured ticket snapshot; it is not in the current `main` tree (verified anonymously, 32 blobs, path absent) and is now git-ignored, but older commits still exist on GitHub by direct commit id. Lead decision: leave as is, or re-create the repo under a fresh name. Details of the affected revisions were sent in the hand-off message instead of this file so the review itself can be published safely.
6. `REVIEW.md` and `problem.snapshot.json` live on the delivery machine only; the ticket snapshot was moved out of the published source directory to `delivery/work/3025-private/`.
