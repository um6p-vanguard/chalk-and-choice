# WP01 — Computorium academic foundation report

**Date:** 25 November 2026  
**Result:** Local WP01 foundation implemented and verified. Live Holon onboarding and deployment remain disabled/unverified. WP02 has not started.  
**Owner:** Vanguard Center  
**Governing inputs:** Holon policy v2.0 (23 October 2026), supplied WP01, and WP00-AM01.

The new independently deployable source lives in [`computorium/`](../../../computorium/README.md). It provides a Django/DRF API, owned PostgreSQL schema and separate Next.js frontend. A learner can read independent course offerings; an educator can teach one scoped section and learn in another course. An active member without academic assignments receives an empty list. Central SuperUser, a service role alone and arbitrary UUIDs confer no academic scope.

The names `Computorium`, `/computorium` and `/computorium-api` are configured working names, not registered production interfaces. [PREFLIGHT.md](PREFLIGHT.md) records source revisions and the start matrix before implementation. [INTEGRATION.md](../../../computorium/INTEGRATION.md) records the full route/credential inventory and unapplied deployment plan. [README.md](../../../computorium/README.md) contains installation, local running, database initialization, migration, fixture, bootstrap and test instructions.

## Touched paths and retained boundaries

| Added path | Delivered work |
| --- | --- |
| `computorium/service.config.json` | Central default product name/slug; backend runtime and frontend build-time override |
| `computorium/backend/config/`, `manage.py`, dependency files | Strict environment settings; native prefixed routes; WSGI/ASGI; exact Python dependency lock |
| `computorium/backend/foundation/models.py`, `migrations/` | Ten foundation models, three versioned PostgreSQL migrations including reviewed composite-FK/history SQL |
| `computorium/backend/foundation/{authentication,scope,services,views,middleware,errors}.py` | Central-session consumer, academic scope, identity/membership linking, audited enrollment transition service, minimal JSON reads, CSRF/origin protection and safe error envelope |
| `computorium/backend/foundation/management/commands/` | Explicit first-course-owner bootstrap and guarded disposable fixture loader |
| `computorium/backend/foundation/fixtures/academic_demo.json` | 32 deterministic synthetic academic records; no session or central account creation |
| `computorium/backend/tests/`, `pytest.ini` | Executed settings, PostgreSQL constraint/history, API scope/identity, provisioning-contract and runtime-role tests |
| `computorium/frontend/` | Next.js app/layout, scoped listing/detail, search/pagination, distinct access states, shared theme, typed API client, standalone startup, lockfile and browser tests |
| `computorium/scripts/` | Explicit one-shot idempotent service database/role initializer |
| `computorium/deploy/`, Dockerfiles, `.env.example` files | Isolated local PostgreSQL recipe, unapplied shared Compose contribution, unapplied OpenShift template and safe configuration examples |
| `computorium/{README,INTEGRATION}.md`, ignore files | Reproducible runbook, ownership/credential separation, integration gates and generated/private-file exclusions |
| `docs/computational-course-service/wp01/` | Preflight and this completion report |

No tracked legacy source changed. All **79 prior files** captured before implementation, including WP00 documents, architecture report and supplied policy, were rehashed unchanged. The platform checkout was read only. No legacy Flask process, shared stack, production database, production route or Worker was changed. No assessment/outcome/content/grade/cohort/audience/artifact/classroom tables, local password/JWT, Django admin, code runner or Celery/Beat service were added. There are no LST adapters, feeds, schemas or dependencies.

## Architecture and identity boundary

```mermaid
flowchart TD
  Browser[Browser: central HttpOnly session_id] --> Front[Next.js /computorium]
  Browser --> API[Django /computorium-api/api/v1]
  API --> Identity[Exact session UUID lookup: bounded Auth Redis GET]
  API --> Membership[Existing active local principal and one membership]
  Membership --> Scope[Active enrollment or explicit current staff grant]
  Scope --> Postgres[Owned PostgreSQL: scoped reads and retained history]
  Auth[Holon Auth owner registration: pending] -. dedicated internal token .-> Provision[Disabled owner role catalog and user linking]
  Provision --> Membership
```

The consumer accepts only a UUID cookie and a strict six-field central identity record. It never enumerates/refreshes/writes Redis sessions and refuses task Redis configuration. Socket operations have one-second bounds and a 16-connection pool. Missing, expired, inactive, malformed or unsupported identities return JSON 401; Redis failure returns 503; valid identity without active local service access returns 403. Login does not create membership or enroll anyone. Profile reconciliation is audited and a conflicting normalized email returns 409 without rebinding a central ID.

Membership has one effective participant/educator/service_admin role. Current local role gates staff grants on every request. Grant validity/revocation and active enrollment periods narrow offerings/sections before search, filtering, counts and pagination. Nested child retrieval applies parent and section scope together. Serializers expose visible sections only and no class roster. CourseAdministration permits only its own course's offerings, and there is no unrestricted admin bypass.

Unsafe browser requests require both an exact configured Origin/Referer origin and CSRF verification. Cookies use a namespaced CSRF path; business APIs never accept a Django session or machine token as browser identity. Responses carry safe JSON errors, UUID correlation IDs and no-store headers. Academic endpoints are read only in WP01; the internal enrollment-transition service is exercised by history tests and has no public mutation endpoint.

## Models and database enforcement

| Model | PostgreSQL / persistence rules |
| --- | --- |
| Principal | Positive immutable central bigint PK; normalized case-insensitive unique email; no password/session fields |
| ServiceMembership | One-to-one principal; constrained single role/status; immutable principal; retained row and audited updates |
| Course | Canonical unique code, active/retired status; referenced history protects deletion |
| CourseOffering | Unique course/year/term/delivery; ordered dates, bounded year, validated IANA timezone/status; immutable course scope |
| Section | Unique offering/code and `(id, offering_id)` pair; immutable offering scope; constrained status |
| Enrollment | Unique principal/offering and `(id, offering_id)` pair; immutable identity/admission; constrained state; retained record |
| EnrollmentPeriod | Composite parent/offering and section/offering FKs; ordered `[start,end)` ranges; GiST exclusion prevents overlap; partial unique permits one open interval; deferred triggers require activated enrollment status to match exactly one open interval; only closing the current interval is mutable; no deletion |
| CourseAdministration | Valid interval, live-pair overlap exclusion; immutable course/principal and start; revoked/closed intervals cannot reopen or be deleted |
| TeachingAssignment | Composite section/offering FK; distinct partial uniqueness for whole-offering and section grants; role/time constraints; immutable grant identity/start; revoked/closed grants cannot reopen or be deleted |
| AuditEvent | Exactly one principal/operator/machine actor, consistent optional course/offering context, append-only update/delete guard |

Foreign keys use PROTECT/RESTRICT. `0001_initial` defines ORM-managed tables/checks/uniqueness/exclusions and the required extension; the controlled initializer prepares the extension before application migrations. `0002_scope_and_history` adds explicit composite keys, immutable identities, enrollment-history coherence and audit guards. `0003_preserve_grants` protects membership/enrollment/grant records and prevents in-place grant revival. All three apply on a fresh PostgreSQL database. Reversal removes the corresponding guards rather than deleting academic rows; initial-schema rollback is a schema operation requiring normal migration-owner control.

The runtime database role has table DML/sequence rights but no superuser, createdb, createrole, replication or bypassrls privilege, no schema creation and no TRUNCATE. Migration ownership and initializer administration are separate credentials/processes. The initializer never rotates an existing password or silently adopts another database owner. Cluster-wide role inheritance/cross-database ACL review remains a platform adoption gate.

## Executed validation

All results below were executed locally on 25 November 2026. PostgreSQL was a new PostgreSQL 17 container, loopback port 55439, with tmpfs storage and no existing/shared volumes. The test runner used its own fresh `test_computorium_harness` database. A second isolated `computorium_local` database exercised the actual initializer, migration owner and restricted runtime role. All records/passwords were disposable test values.

| Check | Measured result / scope |
| --- | --- |
| Backend suite | **75 passed in 4.75 s**, no skips with runtime-role URL supplied; actual PostgreSQL transactions/constraints, no SQLite/ORM substitutes |
| Fresh migration + repeat | Fresh test DB applies all migrations; repeated migrate reports `No migrations to apply`; independent restricted-migrator run also succeeds and repeats without work |
| Database initializer | First run creates named roles/database/extension/grants; second run succeeds without recreating/resetting roles/database or data; idempotent privilege grants are reapplied |
| Runtime privilege checks | Actual restricted connection reads service table; CREATE TABLE, CREATE DATABASE and TRUNCATE raise InsufficientPrivilege; all five prohibited cluster flags false |
| Synthetic fixture | Guarded seed command succeeds through the runtime DML role on the empty disposable service DB; creates academics only |
| Migration consistency | `manage.py makemigrations --check --dry-run`: `No changes detected` |
| Django system checks | `manage.py check`: zero issues; production `check --deploy` / target-cluster admission not claimed |
| Python dependencies | `python -m pip check`: no broken requirements |
| Next.js production build | Passes webpack compilation, TypeScript, static generation and standalone output on Node 22.22.0; nested offering page is dynamic |
| Browser suite | **9 passed in 2.8 s** against the rebuilt standalone production server with actual Chrome; HTTP API fixtures are test-only interception |
| Compose/YAML | Both Compose files and all eight OpenShift YAML documents parse; standalone PostgreSQL Compose validates; shared contribution validates combined with a minimal platform stub, not the live root stack |
| Prior-file integrity | All 79 pre-implementation file SHA-256 hashes unchanged |

Commands below show the executed command forms with disposable credentials replaced by descriptive environment variables. Run them in the indicated directories; the runbook explains environment setup.

```sh
# computorium/backend — test URL must be a disposable harness with test DB rights.
DATABASE_URL="$WP01_HARNESS_DATABASE_URL" \
  COMPUTORIUM_RUNTIME_TEST_DATABASE_URL="$WP01_RUNTIME_DATABASE_URL" \
  ../.venv/bin/python -m pytest -q

# Runtime settings also require DJANGO_SECRET_KEY and AUTH_REDIS_URL.
DATABASE_URL="$WP01_MIGRATION_DATABASE_URL" ../.venv/bin/python manage.py migrate --noinput
DATABASE_URL="$WP01_MIGRATION_DATABASE_URL" ../.venv/bin/python manage.py migrate --noinput
DATABASE_URL="$WP01_MIGRATION_DATABASE_URL" ../.venv/bin/python manage.py makemigrations --check --dry-run
DATABASE_URL="$WP01_RUNTIME_DATABASE_URL" ../.venv/bin/python manage.py check
DATABASE_URL="$WP01_RUNTIME_DATABASE_URL" DJANGO_DEBUG=true ALLOW_SYNTHETIC_DATA=true \
  ../.venv/bin/python manage.py seed_demo
../.venv/bin/python -m pip check

# computorium/frontend — Node 22 on PATH, browser origins empty for these tests.
NEXT_TELEMETRY_DISABLED=1 npm run build
NEXT_TELEMETRY_DISABLED=1 npm test
```

Initializer verification used `scripts/ensure-database.sh` twice with the explicit PGHOST/PGPORT/admin credential and SERVICE_DB_NAME/OWNER/APP_USER credential variables documented in the runbook. Compose verification used `docker compose ... config --quiet`; no rendered secret-bearing configuration or shared process was started.

The browser harness closed its production server after testing. The disposable PostgreSQL container was stopped and removed, discarding its tmpfs test databases. Recreate local storage with the runbook; no test daemon or synthetic session service is left running.

Backend assertions prove duplicate enrollment/single membership rejection, composite FK ownership, overlapping/invalid intervals, legal section transfer retaining history, immutable identities, append-only audits, retained/revoked grants and audited explicit bootstrap. API tests prove cookie/identity failure modes; GET-only Redis handling; no service membership; learner multi-enrollment; teacher A plus independent student access; foreign section search/count/selection and swapped nested IDs; role downgrade/revocation; empty SuperUser scope; normalized identity conflict; pagination; exact credentialed CORS; CSRF and trusted-origin enforcement; JSON/correlation safety and absent unprefixed/internal routes.

Provisioning tests prove role catalog, idempotent single-role linking, changed role/status, wrong/browser/worker/Judge token rejection, exact slug, invalid role/boolean/extra fields and email conflict. They enable an isolated test URL configuration and test token only. These are service-side protocol tests, not Auth registration tests.

Browser checks cover learner cards/details/deep-link refresh, educator teaching and learning, empty assignment, separate 403/503 states, central-login navigation without a `next` promise, 200 responses for namespaced production JavaScript/CSS, and theme saved/OS/cross-tab/unavailable-storage behavior. They do not claim an end-to-end real Auth→API→browser session.

## Real versus mocked platform capabilities

| Capability | Evidence and remaining boundary |
| --- | --- |
| PostgreSQL schema, migrations, transactions, composite/history guards, role permissions | **Real, executed** against isolated PostgreSQL 17 |
| Backend cookie parser, scope, membership and provisioning logic | **Executed** with real database; synthetic central documents/fake Redis confined to tests |
| Frontend production build/server/assets/navigation/theme | **Real, executed** in Chrome; API responses and central login destination intercepted only inside browser tests |
| Current Holon session/provisioning protocol | **Source verified** at the exact revision in preflight; current Observer roles exceed policy and fail closed |
| Actual Auth Redis session, production cookie scope, portal assignment and deactivation | **Unverified live**; no central Redis/account records queried or written |
| Owner catalog registration and live role-link workflow through Auth | **Not applied**; internal boundary disabled by default and production onboarding disabled |
| Container images, arbitrary OpenShift UID/filesystem, deployed probes/Routes/NetworkPolicy | **Templates/source only**; images unbuilt, no cluster validation/application |
| Root shared Compose adoption | **Unapplied contribution**, source reviewed and stub-validated; no real root stack merge/start |
| Worker/Judge and future academic features | Outside WP01; no integration attempted or placeholders implemented |

## Integration gates and next handoff

The remaining gates concern deployment/onboarding rather than the tested local foundation: confirm the provisional name; review/build images and target-cluster security/route behavior; approve service database credentials and platform ACLs; verify real cookie/session/Redis failure behavior; separately authorize Auth owner/catalog registration; prove live create/update/downgrade/disable through Auth; then explicitly bootstrap the first course owner with operator/reason audit. The [integration plan](../../../computorium/INTEGRATION.md) gives the exact proposed owner URL and release sequence.

Public API/health routes and private owner routes must remain distinct at ingress. Internal paths stay unregistered while provisioning is disabled. Production TLS/forwarded-header/HSTS and stricter frontend CSP adoption require the target platform review; no deployment-ready claim follows from local tests.

WP02 may build on immutable central IDs, single-role membership, current academic scope and protected temporal history after a new instruction. It must preserve scoped querysets and explicit grants. Outcome/criterion authoring and all assessment execution remain deferred under WP00-AM01. This work stops at WP01.
