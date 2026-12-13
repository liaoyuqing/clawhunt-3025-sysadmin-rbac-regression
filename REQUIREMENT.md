# REQUIREMENT snapshot - ticket 3025

Source: the dispatcher-captured ticket snapshot kept only on the delivery machine
(`problem.snapshot.json`, git-ignored, intentionally not published with this repo). Title: **S2-IAM-030 Member Space Platform - System Administrator Role
Privilege Escalation Regression**. Category `security`, difficulty `medium`,
price 6840 USD, assignment deadline 2026-12-16T13:13Z, delivery channel
`platform_only` (a public repository is still the default delivery artefact).

## Acceptance criteria (verbatim)

1. All 5 allowed items, 2 real endpoints, and 31 auto-generated denied items passed
2. All 14 permission points prefixed with crm., opp., and lead. returned 403 (test assertion)
3. Assigning a role to oneself returned 403 with error code self_assignment_forbidden (test assertion)
4. Granting sys_admin without a secondary verification within the last 5 minutes returned 401; revoking the sole system administrator returned 409

## Scope items from the description that the suite must honour

- Built-in role `sys_admin`, org level, exercised through `require_permission`.
- Probe routes, permission point registry, `role_matrix.yml` seed, and the real
  employee management and role assignment interfaces (no mocks needed: the app
  ships those interfaces).
- Fictional data: one group, Club A and Club B, two System Administrators
  (Tester A and Tester B, both TOTP enabled) plus two regular employees.
- Allowed 200: `iam.user.read`, `iam.user.manage`, `iam.role.assign`,
  `sys.config.manage`, `audit.log.read` (org scope), `GET /api/iam/users`
  (employees of both clubs), `POST /api/iam/users` (invitation, 201).
- Denied: the other 31 registry points, 403; business subset `crm.`, `opp.`,
  `lead.` = 14 points (separation of duties).
- Escalation rules: self grant 403 `self_assignment_forbidden`; self deactivation
  403; `sys_admin` grant without `otp` in `amr` or with a verification older than
  5 minutes 401 `step_up_required`; revoking the sole admin 409.
- Parameterised generation; failure messages print role, permission point,
  expected and actual status code.
- Deliverables: `test_role_sys_admin.py`, role matrix fixture, JUnit XML report,
  README with case list and escalation scenario descriptions.

## How each AC is implemented and proven

| AC | Implementation | Case(s) | Evidence |
| --- | --- | --- | --- |
| 1 | `app/permissions.py` derives 31 denied points; probes in `app/routers/probes.py`; real endpoints in `app/routers/iam_users.py` | 5 allowed + 2 endpoints + 31 generated denials = 38 cases, plus 2 count guards | `docs/evidence/01-pytest-suite.log`, `04-junit-summary.log` |
| 2 | `biz_denied()` derivation and the 14 point loop | `test_business_points_are_fourteen_and_span_all_three_prefixes`, `test_business_prefix_points_denied_403`, `test_prefix_derivation_follows_registry_not_a_frozen_count` | same logs, red control `grant_all_permissions` -> 31 failures |
| 3 | `app/services.py::assign_role` self guard; `set_user_status` self guard | 3 self grant cases + self deactivation + 3 positive controls | `03-red-control.log` row `self_assign_off` = 3 failures |
| 4 | `app/auth.py::step_up_valid`; `app/services.py::revoke_role` sole-admin guard | 5 step-up cases + 2 revoke cases + frozen-clock case | `03-red-control.log` rows `step_up_off` and `last_admin_off`; `05-live-smoke.log` |

## Count convention (why 38 and why 57)

AC1 enumerates **38 items**: 5 allowed points + 2 real endpoints + 31 generated
denials. The suite tags exactly those 38 cases with `@pytest.mark.ac1` and
`test_ac1_case_count_is_thirty_eight` asserts the marker count is 38, so the
number is computed from collection rather than typed twice. Two further cases
guard the registry shape and the count itself; AC2, AC3 and AC4 add 3 + 7 + 7
cases. Total collected = 38 + 2 + 3 + 7 + 7 = 57.

## Deviations and notes

- The proposal promised `len(DENIED)==31` and collector count 38; both hold for
  the AC1 core. The proposed "inject demo.future.read" reverse check is replaced
  by a real `IAM_FAULT=registry_drop` run plus a pure-function check
  (`test_prefix_derivation_follows_registry_not_a_frozen_count`), which proves the
  same property without mutating a file during the test.
- PostgreSQL 16 + Redis are part of the platform conventions but this ticket is a
  test regression; the app runs on SQLite for the suite and the README documents
  the `DATABASE_URL` switch. No Redis path is used by the tested endpoints.
- `delivery_channel=platform_only`: a public repository is still published and
  linked, as required by the delivery convention.
