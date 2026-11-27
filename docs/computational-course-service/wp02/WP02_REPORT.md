# WP02 — Scoped academic administration and Holon provisioning

**Date:** 25 November 2026  
**Owner:** Vanguard Center  
**Result:** Implemented and locally validated. Live Holon registration/onboarding remains disabled and unverified. WP03 has not started.

Computorium now supports course-admin workflows for offering/section metadata, explicit enrollment and section transfer, teaching/mentor grants, study groups, learner sets and safe academic audit reads. The Next.js administration page calls these transactional APIs. Current section instructors/teaching assistants can read only their authorized roster/history; mentors see currently assigned groups and eligible current members. Local service administrators may manage explicitly local cohorts without acquiring classroom authority.

[PREFLIGHT.md](PREFLIGHT.md) records the inspected revisions, untracked starting work and baseline. The [runbook](../../../computorium/README.md), [complete route/action matrix and typed command contract](../../../computorium/API_CONTRACT.md), and [integration plan](../../../computorium/INTEGRATION.md) describe operation and remaining platform gates. Names and prefixes remain provisional.

## Changed source

| Paths | Change |
| --- | --- |
| `backend/foundation/models.py`, new migrations `0004_academic_administration`, `0005_administration_guards` | Seven scoped population/grant models, unique audited request IDs and PostgreSQL guards; WP01 migrations retained unchanged |
| New `backend/foundation/administration.py` | Separate operation policies, scoped parent resolution, row-locked commands, target eligibility, optimistic revisions, request replay and reasoned audit |
| New `backend/foundation/admin_api.py`, `backend/config/urls.py` | Strict typed request schemas, scoped collection/detail projections, safe conflicts and versioned business routes |
| `backend/foundation/{scope,services,views}.py` | Mentor offering scope, atomic transfer/group cleanup, principal locking and stricter provisioning identity/service validation |
| New fixture `backend/foundation/fixtures/administration_demo.json`, updated `seed_demo` | Fifteen deterministic additions to the 32-record WP01 fixture; combined seed is atomic and refuses nonempty data |
| New `backend/tests/test_administration.py`, updated provisioning/settings tests | Real constraints, concurrency, migration upgrade, rollback, scoped API and eligibility lifecycle validation; model-boundary test now permits exactly the WP02 subset |
| New `backend/tests/browser_server.py` | Explicit opt-in loopback-only test HTTP harness; synthetic central lookup only, real Django/PostgreSQL |
| New frontend `/administration` page, component and browser tests; updated layout/CSS/API client | Authorized offering selector, sections/roster/grants/groups/populations/audit, confirmation/reason, CSRF writes and safe retry IDs; scoped read-only staff/mentor views |
| `computorium/{README,INTEGRATION}.md`, new `API_CONTRACT.md`, this WP02 documentation | Reproducible running/testing, action matrix, route inventory and unresolved live gates |

Thirteen pre-existing service files were extended; no source outside `computorium/` was modified. The 148-file starting manifest was checked: all 83 pre-existing files outside the new service, including legacy Flask, root architecture/policy and WP00/WP01 documents, remain unchanged. Tracked Git diff remains empty because the new service/docs were already untracked. No staging/reset or shared platform edit occurred.

## Authorization, transactions and retained history

One immutable positive central Auth ID still has exactly one effective ServiceMembership role. Neither central SuperUser nor local educator/service_admin implies any academic grant. The new policies distinguish course administration, current roster, mentor groups and local directory operations. All lists and nested reads scope before filtering, count and pagination. Foreign/missing child-parent combinations share safe 404 responses. Staff roster/period views omit email and private audit reasons.

Only an explicit current course administrator writes academic data. Writes derive the actor and scoped parent on the server, require a nonblank reason/UUID request ID and reject extra actor/owner fields. Updates/revokes require the current revision. Commands lock the active principal/membership and authorized offering before affected records; database constraints remain the final boundary. Identical request IDs/bodies replay the audited result. Changed bodies or stale revisions return safe 409. Conflicting simultaneous transfers produce one committed history; duplicate simultaneous requests replay one result. Integrity/deadlock/lock failures roll back before the API returns a safe conflict.

Enrollment transitions close the current period and append the next `[start,end)` period. They atomically terminate incompatible section-group memberships; inactive statuses terminate current group membership. Reactivation never reopens those rows. Historical reads scope each period by its recorded section using the reader's current grant. A learner's move to B does not expose their earlier A period to a B-only instructor. There are no attempts, grades or learner-work tables in this WP.

The concrete staff lifecycle rule is **revoke on loss of eligibility**. A database trigger runs inside membership provisioning/update when status is disabled or role becomes participant. It revokes current/future teaching, mentor and course-administration grants, increments revisions and appends scoped machine audit records. Educator→participant→educator and active→disabled→active both retain closed rows without reviving access. A newly authorized grant requires a new row/interval. The migration also closes pre-WP02 ineligible grants. No academic history is deleted.

Teaching and mentor creation require a known, active provisioned educator/service_admin; self-grants are refused. Nullable section scope explicitly distinguishes whole-offering grants. No course-creation API or unrestricted Django admin was added. Initial owner creation remains the explicitly audited operator bootstrap; service_admin cannot self-appoint through browser APIs.

## Added database invariants

The schema has seventeen domain models: the existing ten plus StudyGroup, GroupMembership, MentorAssignment, Cohort, CohortMembership, LearnerSet and LearnerSetMember.

| Area | PostgreSQL enforcement |
| --- | --- |
| Scoped relationships | Composite group/section/offering, group-member/group/offering, group-member/enrollment/offering, mentor/group/offering and learner-set-member/set/enrollment/offering FKs |
| Groups | Unique offering/code; group scope immutable; ordered membership intervals and pairwise nonoverlap; eligibility requires active local access, active enrollment/current period and matching section |
| Mentor/staff | Eligible provisioned staff required at creation; mentor nonoverlap; teaching exclusion also covers finite/future intervals and whole-offering NULL section scope; grant scope/start immutable and revoked/closed history cannot reopen/delete |
| Transfers | Deferred group-coherence triggers reject an enrollment change that leaves incompatible active membership; original enrollment/history coherence and range constraints remain |
| Cohorts | Unique non-null source/external key, bounded admitting year, ordered nonoverlapping membership intervals; history may only close, never rewrite/delete |
| Learner sets | Single immutable offering root; same-offering membership unique; insertion requires active enrollment and an editable set; retained selection rows |
| Audit/retries | Unique actor/request UUID plus append-only audit; retained population rows and immutable ownership; request fingerprint/result replay held in the same transaction |

Migrations are additive and versioned; `0001`–`0003` were not rewritten. Fresh application and a populated WP01→WP02 upgrade were executed on disposable PostgreSQL. The upgrade test proves period IDs/reasons remain intact and a stale pre-WP02 staff grant is terminated without deletion. New overlap constraints deliberately fail conflicting existing data rather than silently merging it; production reconciliation remains a separate gate. No real legacy or platform data was migrated.

## Executed validation

Tests ran on a new isolated PostgreSQL 17 container, with synthetic identities/data only. The container used loopback port 55439, tmpfs and no shared volume. The normal suite created its own `test_computorium_harness` database. `computorium_local` verified initializer/migrator/runtime separation; `computorium_browser_final` was newly initialized and seeded for the clean final Chrome run. Earlier disposable browser data was not overwritten to rerun tests.

Host versions: Python 3.10.12, Django 5.2.19, DRF 3.16.1, psycopg 3.3.9, Node 22.22.0, Next.js 16.4.6, React 19.3.1 and Playwright 1.65.1. The database was PostgreSQL 17.11 (Debian 17.11-1.pgdg13+2); Chrome was 153.0.8010.52. Container images and OpenShift admission were not built/tested by WP02.

| Check | Executed result |
| --- | --- |
| Unchanged WP01 backend baseline | 74 passed, one optional runtime-role check skipped before its separate database was initialized |
| Unchanged WP01 frontend baseline | Production build passed; 9 Chrome tests passed in 2.9 s |
| Final backend suite | **105 passed in 8.43 s**, no skips; includes WP01 regressions and the real runtime-role test |
| Final frontend production build | Passed compilation, TypeScript, generation and standalone output, including namespaced administration page |
| Final Chrome suite | **17 passed in 21.3 s**, no skips: five real Django/PostgreSQL browser workflows, nine WP01 regressions, three intercepted safe error states |
| Migration checks | Fresh migrations succeed; populated WP01 upgrade succeeds; second migrate reports no work; makemigrations check reports no changes |
| Runtime and settings | Actual runtime role cannot CREATE TABLE, CREATE DATABASE or TRUNCATE; Django check has zero issues; pip check has no broken requirements |
| Fixture | Combined 47-record seed loads using the restricted runtime role; failed initial timestamp load rolled back fully |
| Integrity | Starting manifest rechecked; protected legacy/root/WP00/WP01 files unchanged |

Final command forms, with disposable credentials replaced by descriptive environment variables:

```sh
# computorium/backend
DATABASE_URL="$WP02_HARNESS_DATABASE_URL" \
  COMPUTORIUM_RUNTIME_TEST_DATABASE_URL="$WP02_RUNTIME_DATABASE_URL" \
  ../.venv/bin/python -m pytest -q --tb=short

DATABASE_URL="$WP02_MIGRATION_DATABASE_URL" DJANGO_SETTINGS_MODULE=config.test_settings \
  ../.venv/bin/python manage.py migrate --noinput
DATABASE_URL="$WP02_MIGRATION_DATABASE_URL" DJANGO_SETTINGS_MODULE=config.test_settings \
  ../.venv/bin/python manage.py makemigrations --check --dry-run
DATABASE_URL="$WP02_RUNTIME_DATABASE_URL" DJANGO_SETTINGS_MODULE=config.test_settings \
  ../.venv/bin/python manage.py check
../.venv/bin/python -m pip check

# On a separately initialized fresh loopback Computorium browser database:
DATABASE_URL="$WP02_BROWSER_RUNTIME_DATABASE_URL" DJANGO_SETTINGS_MODULE=config.test_settings \
  ALLOW_SYNTHETIC_DATA=true ../.venv/bin/python manage.py seed_demo --administration
WP02_BROWSER_HARNESS=true DATABASE_URL="$WP02_BROWSER_RUNTIME_DATABASE_URL" \
  ../.venv/bin/python -m tests.browser_server

# computorium/frontend, Node 22 on PATH
NEXT_TELEMETRY_DISABLED=1 npm run build
WP02_LIVE_API_TESTS=1 NEXT_TELEMETRY_DISABLED=1 npm test
```

The initializer was executed before migrations with explicit service database/role names and isolated administration credentials. The API/browser harness used the DML role; migration credentials were not given to web code. The runbook explains the complete initializer environment, fresh browser database naming, opt-in harness and cleanup.

After validation, Playwright closed the frontend server, the guarded Django test server was stopped, and the disposable PostgreSQL container was removed with its tmpfs databases. No test service or synthetic session server remains running. Markdown links, JSON, changed-file whitespace and public-bundle private-configuration markers were checked successfully; no private configuration markers were found in browser assets.

Tests cover independent teaching/student scopes, A/B count/search/page/write boundaries, no inherited service-admin/SuperUser powers, audited metadata/grants, enrollment→transfer→withdraw→reactivate history, concurrent identical/competing requests, full rollback after a later actual FK failure, same-offering group/set constraints, finite/future group cleanup, mentor revocation, cohort non-authority, strict provisioning/token/identity conflicts, current/future staff lifecycle and CSRF/origin/credential separation.

The real Chrome administrative journey created a section, enrolled a known principal, created a section group, added its member, assigned/revoked teaching and mentor grants, transferred the learner (closing group membership), withdrew/reactivated them, selected a learner set, inspected audit history, switched courses and refreshed the namespaced URL/theme. Other real browser checks demonstrate unassigned state, section-limited staff view, mentor-group view and a foreign offering deep-link denial. Synthetic response interception remains limited to explicit error/theme/foundation tests.

Observed failures were corrected before the final runs: a PL/pgSQL record-field branch in a deferred trigger, missing explicit fixture timestamps, a misplaced test assertion, browser selector/label assumptions, asynchronous refresh waits and test proxy teardown. One build command initially used the repository root instead of the frontend directory and was rerun from the correct directory. No failed test is represented as passing or left unresolved.

## Platform boundary and handoff

Holon source remains at `f84d2d5eb2f17d6dc415684301fb4507d3128dd6`. Its current service-management payload/catalog/response contract was rechecked; the service implementation is tested locally. Provisioning still requires its distinct constant-time checked token, one exact `service=computorium` selector, typed identity/scalar role/literal active boolean and positive bigint. Wrong/multiple roles, bad credentials, email collision and malformed identifiers fail without mutation. Browser/worker/Judge credentials do not authenticate owner endpoints.

**Real locally:** PostgreSQL migrations/constraints/locks, scoped Django services/APIs, runtime privilege separation, Next production build and Chrome workflows. **Synthetic only in tests:** central identities and session lookup; selected browser API/error responses. No live Auth Redis was queried or written. The test-only HTTP harness creates no Redis session and is not imported by application runtime. Protocol tests and a browser proxy do not establish live Auth registration.

No authoritative cohort integration is available. Cohorts are explicitly local curated records, not an institutional directory clone. Their membership never creates local service access or enrollment. Learner sets use explicit authorized active enrollments; no cohort synchronization, implicit population expansion or auto-enrollment was invented.

The unresolved live gates remain separate: confirm the provisional name, build/review images and cluster policy, approve database/Redis/secret wiring, verify real cookie/session/logout behavior, separately authorize owner/catalog registration and internal networking, and prove create/update/downgrade/disable through Auth itself. Provisioning remains disabled by default, absent from public Routes and unregistered in Auth. Shared Compose/OpenShift contributions remain unapplied. No production/shared database, student records, ingress, credentials, Flask or Worker was changed.

The next work package must preserve the action matrix, current membership/grant checks, recorded-section history and transaction/idempotency contract. Assessment authoring, native outcomes, releases, submissions, grading, Worker/Judge and historical import remain excluded. Work stops after WP02; WP03 is not started.

Implementation references: row-lock behavior was checked against [Django select_for_update](https://docs.djangoproject.com/en/5.2/ref/models/querysets/#select-for-update); relational/exclusion constraints against [PostgreSQL 17 constraints](https://www.postgresql.org/docs/17/ddl-constraints.html). These references explain framework/database behavior; the test results above come from executed local checks.
