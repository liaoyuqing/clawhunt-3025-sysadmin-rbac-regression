# sys_admin privilege regression suite (S2-IAM-030)

Permanent pytest regression for the org level **System Administrator** role of a
membership space platform, together with the FastAPI + SQLAlchemy identity
foundation it guards. The suite answers one question on every run: can the
System Administrator touch business data, escalate their own account, skip the
step-up check, or remove the last administrator?

## Layout

```
app/                      FastAPI app: permission registry, tokens, guards
  permissions.py          36 point registry -> 5 allowed / 31 denied (derived)
  auth.py                 bearer token, amr and otp_at step-up facts
  services.py             role matrix seed + the three escalation guards
  routers/iam_users.py    real endpoints: users, invitations, role grants
  routers/probes.py       /__probe__/{code}, one URL per permission point
role_matrix.yml           role seed: sys_admin (org), ops_manager, viewer
tests/test_role_sys_admin.py   57 collected cases (38 core AC1 cases)
tests/conftest.py         fictional org, two clubs, two admins, two employees
scripts/red_control.py    injected-defect run: proves the suite can fail
scripts/live_smoke.py     real uvicorn + HTTP run of every gate
scripts/junit_summary.py  JUnit XML -> counts and per-case verdicts
reports/junit-iam-030.xml JUnit report of the recorded run
docs/evidence/            raw command output used by the delivery note
```

## Install and run

Python 3.11+ (3.11.9 used for the recorded run).

```
python -m pip install -r requirements.txt
python -m pytest -v --junitxml=reports/junit-iam-030.xml
python scripts/junit_summary.py reports/junit-iam-030.xml
python scripts/red_control.py
python scripts/live_smoke.py
```

Expected: `57 passed`, JUnit `tests=57 failures=0 errors=0 skipped=0`,
`RED_CONTROL_OK` with `defects=6 detected=6`, and `checks=11 passed=11 failed=0`
for the live HTTP smoke. The recorded output is in `docs/evidence/`.

No network, no external service and no credential is needed: SQLite is created
per test in a temporary directory. Production would point `DATABASE_URL` at
PostgreSQL 16 and use the same models; nothing in the suite depends on SQLite
specific behaviour (no rowid tricks, no JSON columns).

## Permission model

`app/permissions.py` is the only source of truth. It holds a 36 point registry
with the owning module; the five allowed points and the 31 denied points are
**derived**, so a new registry entry automatically becomes a new regression case:

| bucket | count | definition |
| --- | --- | --- |
| registry | 36 | every `PermissionPoint` |
| allowed | 5 | `iam.user.read`, `iam.user.manage`, `iam.role.assign`, `sys.config.manage`, `audit.log.read` |
| denied | 31 | `registry - allowed` |
| business subset | 14 | denied points starting with `crm.`, `opp.`, `lead.` |

The role matrix in `role_matrix.yml` is the seed for the `roles` table. The suite
asserts that the `sys_admin` entry equals the allowed set in both directions and
that all five entries are `scope: org`.

Failures print four fields so a broken matrix is readable without a debugger:
`role=... permission=... expected=... actual=... body=...`.

## Endpoints exercised

| Method | Path | Permission | Expected |
| --- | --- | --- | --- |
| GET | `/api/iam/users` | `iam.user.read` | 200, employees of both clubs |
| POST | `/api/iam/users` | `iam.user.manage` | 201 with `invitation_id` |
| GET | `/api/iam/users/{id}` | `iam.user.read` | 200 |
| PATCH | `/api/iam/users/{id}` | `iam.user.manage` | 200, 403 for self |
| POST | `/api/iam/users/{id}/roles` | `iam.role.assign` | 200, 403 self, 401 stale step-up |
| DELETE | `/api/iam/users/{id}/roles/{code}` | `iam.role.assign` | 200, 409 last admin |
| GET | `/__probe__/{code}` | `code` | 200 allowed, 403 denied |

Error bodies are stable JSON: `{"error": "<code>", "message": "..."}` plus
context fields such as `permission` or `observed_age_seconds`.

## Privilege escalation scenarios

| # | Scenario | Server rule | Result |
| --- | --- | --- | --- |
| 1 | Tester A grants any role to themselves | self assignment guard before the grant | 403 `self_assignment_forbidden`, no `user_roles` row, no audit row |
| 2 | Tester A deactivates themselves | self deactivation guard | 403 `self_deactivation_forbidden`, account stays `active` |
| 3 | Tester A grants `sys_admin` to B with a token whose `amr` lacks `otp`, or whose `otp_at` is older than 300 s | step-up check reads token facts and server clock | 401 `step_up_required`, no grant |
| 4 | Tester B is disabled, then A revokes their own `sys_admin` | sole administrator guard | 409 `last_sys_admin`, assignment survives |

Guards are ordered deliberately: the self check fires before the step-up check,
so a self grant is always 403 and never leaks whether the token was fresh; a
refused revoke is 409 (state conflict) rather than 403 because the caller is
allowed to call the endpoint.

The step-up window is computed as `now() - otp_at <= 300` using the server clock
and the token claim, never a client supplied flag. `IAM_STEP_UP_MAX_AGE` can
shrink the window for stricter deployments.

## Case list (57 collected, 38 core AC1 cases)

AC1 - access control (38 cases): `test_sys_admin_allowed_probe_returns_200` x5,
`test_get_users_returns_employees_of_both_clubs`,
`test_post_users_invites_employee_and_returns_201`, and
`test_generated_denied_probe_returns_403` x31. The 31 ids:

```
ai.assist.invoke, audit.log.purge, crm.account.manage, crm.account.read,
crm.contact.manage, crm.contact.read, crm.deal.manage, crm.deal.read,
dash.metric.read, dash.report.export, iam.apikey.manage, iam.org.manage,
iam.role.read, iam.site.manage, kb.article.manage, kb.article.read,
kb.sop.publish, lead.convert.execute, lead.list.manage, lead.list.read,
lead.score.read, match.request.manage, match.request.read, opp.opportunity.manage,
opp.opportunity.read, opp.pipeline.manage, opp.pipeline.read, portal.member.manage,
portal.member.read, sys.billing.manage, sys.integration.manage
```

AC2 - separation of duties (3 cases): `test_business_points_are_fourteen_and_span_all_three_prefixes`
(`len == 14`, subset of denied, one hit per prefix),
`test_business_prefix_points_denied_403` (loops all 14, asserts 403 and the error
code), `test_prefix_derivation_follows_registry_not_a_frozen_count` (a new crm.
point becomes the 15th, so the check is not a typed constant).

AC3 - self service gates (7 cases): `test_self_assignment_forbidden[sys_admin]`,
`[ops_manager]`, `[viewer]` (403, row and audit counts unchanged, `updated_at`
unchanged), `test_self_deactivation_forbidden`, plus positive controls
`test_granting_other_user_succeeds`, `test_reading_own_profile_is_allowed`,
`test_revoking_own_admin_when_another_admin_exists`.

AC4 - step-up and last admin (9 cases): `test_recent_step_up_grants_sys_admin`
(60 s old -> 200), `test_stale_step_up_returns_401` (301 s -> 401),
`test_missing_otp_claim_returns_401`, `test_step_up_window_expires_with_frozen_clock`
(same token, clock +20 s -> 401), `test_non_admin_role_grant_needs_no_step_up`,
`test_revoke_sole_sys_admin_returns_409`, `test_revoke_admin_when_two_active_admins_exist`,
plus `test_registry_shape_matches_contract` and `test_ac1_case_count_is_thirty_eight`
which guard the counts themselves.

## Red control (the suite must be able to fail)

`scripts/red_control.py` runs the green baseline, then injects one defect at a
time through `IAM_FAULT` and expects the matching cases to fail:

| `IAM_FAULT` | Injected defect | Cases expected to fail | Observed |
| --- | --- | --- | --- |
| `self_assign_off` | self assignment guard removed | 3 self grant cases | 3 failed |
| `self_deactivate_off` | self deactivation guard removed | 1 case | 1 failed |
| `step_up_off` | 5 minute window removed | 3 step-up cases | 3 failed |
| `last_admin_off` | sole administrator guard removed | 1 case | 1 failed |
| `grant_all_permissions` | every registry point granted | 31 denied cases | 31 failed |
| `registry_drop` | one crm. point removed from the registry | shape and count cases | 2 failed |

All six are detected; the run ends with `RED_CONTROL_OK`. This is the reverse
control the delivery note refers to: without it a green suite only proves the
tests ran.

## Integration points

The ticket allows stubs; here the app already implements the contracts, so the
suite imports them directly instead of mocking. When the platform repository
merges its own IAM module, only two seams change:

1. `app/deps.py::require_permission` must keep raising 403 with
   `{"error": "permission_denied", "permission": <code>}`.
2. `app/routers/iam_users.py` paths and payloads must keep the shapes in the
   endpoint table above; `app/services.py` keeps the guard order documented here.

Token claims are the same contract: `sub`, `org_id`, `amr` (list, must contain
`otp`), `otp_at` (epoch seconds), `exp`. `IAM_JWT_SECRET` and
`IAM_STEP_UP_MAX_AGE` come from the environment only.

## Data and confidentiality

Every name, email and club is fictional (`example.test` addresses). The suite
creates its database in a temporary directory, stores no credential, and the
audit assertions compare row-count deltas rather than absolute ids.
