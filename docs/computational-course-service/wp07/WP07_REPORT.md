# WP07 — Private Artifact Storage and Artifact-Backed Assessment Responses

**Product** · Computorium (provisional)  
**Owner** · Vanguard Center  
**Date** · 27 November 2026  
**Classification** · Internal

## Result

The learner workspace accepts bounded UTF-8 source for manual code questions, literal text or CSV and qualifying PNG files, and PNG plots bound to a specific source snapshot. Learners upload private objects, bind ready references through the existing attempt revision, restore them on refresh and submit mixed assessments. Submitted references are frozen with the exact stored bytes and display **Awaiting evaluation**.

WP07 adds one Artifact table. The application now has 40 domain models and 15 foundation migrations. Migration 0014 adds artifact identity, draft response slots and a digest version. Migration 0015 enforces composite offering ownership, valid draft parts and source pairing, append-only object identity, audited state changes and submitted retention.

| Area | Delivered |
| --- | --- |
| Scope | Delivery artifacts pin offering, enrollment, attempt, part and uploader. Private curriculum ownership is represented for future staging. This package exposes learner routes exclusively. |
| Transport | Authenticated length-bounded binary streaming through Django WSGI. Storage key generation is independent of public IDs. Scope and published format determine allowable bytes. |
| Formats | Source is inert UTF-8. Verified PNGs are decoded within explicit dimensions and re-encoded without metadata. PDF, JPEG and archives lack an approved scanner and remain unavailable. |
| State | Two-phase pending reservation, conditional object creation, byte verification and locked permission recheck. Ready objects can be bound. Submission retains the selected objects and their pins. |
| Private display | Opaque metadata, safe attachments and explicitly requested PNG preview through current entitlement checks. Source code is loaded only through an owned download. |
| Recovery | Bounded dry-run inventory reports pending, quarantined, missing, corrupt, unreferenced and submitted states. Identical authorized retries recover interrupted reservations. Manual quarantine review requires the original verified bytes and an explicit audited apply. |
| Digests | Schema 1 remains byte-compatible. Schema 2 includes exact artifact UUID, size, type, SHA-256 and source linkage. No original publication or submission is rehashed. |

Published manual code uses the declared language suffix. A published plot kind that permits PNG requires an exact same-part source snapshot under the WP07 taking contract. Existing published definitions remain intact. Automatic code publication remains blocked. See the [artifact contract](../../../computorium/ARTIFACT_CONTRACT.md) and [attempt contract](../../../computorium/ATTEMPT_CONTRACT.md).

## Source and environment

Workspace HEAD `1c0225f1eb5232d7e325cbdf610bfc0d8b17a6e2`. **Computorium, docs, architecture and integration policy remain untracked.** A reviewed Git checkpoint is recommended before relying on the workspace as a versioned baseline. No staging, reset or commit occurred. The shared Holon root and Auth revisions and pre-existing worktree differences are recorded in [PREFLIGHT.md](PREFLIGHT.md).

The starting manifest records 221 source files. The SHA-256 of the inventory in `/tmp/wp07-baseline-files.json` is `2a69f088e77409b8fdabaa861cdd33fa29d90636ec670254f81a90341dfa8067`. WP07 changes the backend configuration/dependency list, binary CSRF integration, URL registry, attempt model/validation/API/services, model registry and demo seeder. New backend modules implement artifact models, storage, format policy, staging, restricted API and two management commands. New migrations are 0014/0015. Tests add the artifact cases and two frozen response manifest vectors. The exact model allowlist now permits the new table. The WP05 and WP06 migration regressions keep their pinned historical assertions and restore the actual leaf schema in cleanup. The frontend adds the artifact editor, binary API helper, private previews and downloads, attempt workspace integration and two Chrome cases. Contracts and WP07 documentation describe the storage and delivery boundaries.

The local runtime used PostgreSQL **17.11**, Python **3.10.12**, Django **5.2.19**, DRF **3.16.1**, psycopg **3.3.9**, Pillow **12.3.0**, boto3 **1.44.12**, Node **22.22.0**, Next **16.4.6**, React **19.3.1**, Playwright **1.65.1**, Chrome **153.0.8010.52** and the existing guarded synthetic central identities. Build requirements select the Pillow 13 pin for Python 3.11 and newer. Its production container was not exercised. The test database was a fresh PostgreSQL 17 tmpfs container on 127.0.0.1:55439. Separate roles performed initialization, migrations and runtime requests. Storage ran against explicit owner-only directories outside the workspace.

| Directory | Changed or added files |
| --- | --- |
| `computorium/` | API_CONTRACT.md, ARTIFACT_CONTRACT.md, ATTEMPT_CONTRACT.md, AUTHORING_CONTRACT.md, DELIVERY_CONTRACT.md, INTEGRATION.md, README.md |
| `computorium/backend/` | requirements.txt, config/settings.py, config/urls.py |
| `computorium/backend/foundation/` | artifact_api.py, artifact_models.py, artifact_policy.py, artifact_storage.py, artifacts.py, attempt_answers.py, attempt_api.py, attempt_models.py, attempts.py, authentication.py, models.py |
| `computorium/backend/foundation/management/commands/` | reconcile_artifacts.py, seed_artifacts.py, seed_demo.py |
| `computorium/backend/foundation/migrations/` | 0014_private_artifacts.py, 0015_artifact_guards.py |
| `computorium/backend/tests/` | test_artifacts.py, test_attempts.py, test_delivery.py, test_settings.py, wp06_artifact_compat.json, wp07_artifact_golden.json |
| `computorium/frontend/` | app/style.css, components/artifact-answer.tsx, components/assessment-workspace.tsx, lib/api.ts, tests/artifacts.spec.ts |
| `docs/computational-course-service/wp07/` | PREFLIGHT.md, WP07_REPORT.md |

## Executed validation

| Check | Actual result |
| --- | --- |
| Unchanged WP06 backend | **218 passed in 69.60 s** |
| Unchanged WP06 Chrome baseline | Production build passed. **32 passed in 51.7 s** with delivery fixtures and **6 passed in 4.5 s** with attempt fixtures. |
| Final backend | **255 passed in 106.93 s**, including all 218 prior cases and 37 WP07 cases. |
| Final production build and Chrome | Production webpack, TypeScript and standalone build passed. **32 earlier cases passed in 51.4 s**, **6 WP06 cases in 4.6 s** and **2 WP07 cases in 3.7 s**. The two WP07 cases used actual private filesystem storage. |
| Migrations and runtime | Fresh 0001–0015 and populated 0013→0015 passed. Repeat migration no-op, no model drift and zero Django check issues. The actual runtime role read four browser-retained artifacts. CREATE SCHEMA, CREATE TABLE and non-cascading DROP SCHEMA each failed with PostgreSQL SQLSTATE 42501. |
| Historic vectors | The actual pre-WP07 submitted manifest and digest verified exactly after migration. All six WP03 and two WP04 publication and public checksum vectors matched. |
| Independent schema-2 fixtures | Upgraded and fresh databases, independent Python processes and different private storage directories produced byte-identical canonical manifests and SHA-256 `3d50894760b563eac8a71584b5bfa439a5d74243ba34a301d3e50b5e3b61fb25` from the same fixed synthetic response identities and bytes. |
| Dependencies and source | `pip check` found no broken requirements. Production `npm audit` reported zero vulnerabilities. All 39 touched files passed link, JSON and whitespace checks. The other 199 starting files, including migrations 0001–0013, earlier WP reports and the legacy source, matched their SHA-256 inventory. All 28 public JavaScript assets passed the credential and private fixture marker scan. |

The PostgreSQL and filesystem tests cover real same-owner mixed submission, independent COMP101 and COMP201 attempts and sections, foreign and non-ready bindings, retention and raw SQL immutability, PNG source pairing, format/byte/dimension bounds, duplicate uploads, object and transaction failure, revocation during upload, save during integrity preparation, quota, corruption, symlinks, scope-first parsing and replay recovery. Scanner-dependent profiles are rejected. The S3 adapter interface test checks conditional creation with a test client. It does not qualify MinIO or a scanner.

Chrome used the actual Django/PostgreSQL/private storage system with synthetic identity lookup and the existing local HTTP forwarding harness. The artifact journeys exercised upload, binding, refresh, stale PNG replacement, inline preview, submitted read-only history, actual download and oversized file rejection. The earlier error-state tests kept their isolated HTTP interceptions. Chrome emitted the inherited NO_COLOR/FORCE_COLOR warning.

Development validation identified DRF's pre-view parsing of a binary POST during CSRF validation, a retention trigger alias collision and historical migration tests that left the schema at an earlier head. The binary path now validates the same CSRF header without parsing the body, the SQL alias is unambiguous and migration tests restore the current schema. The historical version-1 replay continues to use the originally recorded receipt.

## Reproduction

Commands use disposable roles and paths. Initialize the database with the existing `ensure-database.sh` before applying migrations.

```sh
# Repository root with disposable PostgreSQL URLs
DATABASE_URL='<test-admin-url>' COMPUTORIUM_RUNTIME_TEST_DATABASE_URL='<runtime-url>' \
  computorium/.venv/bin/python -m pytest computorium/backend -q --tb=short

# computorium/backend with current test settings and migrator URL
DJANGO_SETTINGS_MODULE=config.test_settings DATABASE_URL='<migrator-url>' ../.venv/bin/python manage.py migrate --noinput
DJANGO_SETTINGS_MODULE=config.test_settings DATABASE_URL='<migrator-url>' ../.venv/bin/python manage.py makemigrations --check --dry-run
DJANGO_SETTINGS_MODULE=config.test_settings DATABASE_URL='<migrator-url>' ../.venv/bin/python manage.py check
../.venv/bin/python -m pip check

# Original browser fixture sets use storage disabled
# Seed --delivery, run the 32 earlier cases, then append seed_attempts for the six WP06 cases.
# computorium/frontend with Node 22 and the guarded Django test harness
NEXT_TELEMETRY_DISABLED=1 npm run build
WP02_LIVE_API_TESTS=1 WP03_LIVE_API_TESTS=1 WP04_LIVE_API_TESTS=1 WP05_LIVE_API_TESTS=1 \
  npm test -- --grep-invert 'WP06|WP07'
WP06_LIVE_API_TESTS=1 npm test -- tests/attempts.spec.ts

# Fresh disposable WP07 browser database, initialize and migrate as above
# computorium/backend
DJANGO_SETTINGS_MODULE=config.test_settings ALLOW_SYNTHETIC_DATA=true DATABASE_URL='<runtime-url>' \
  ../.venv/bin/python manage.py seed_demo --artifacts
mkdir -m 700 /tmp/computorium-wp07-private
COMPUTORIUM_ARTIFACT_BACKEND=filesystem COMPUTORIUM_ARTIFACT_FS_ROOT=/tmp/computorium-wp07-private \
WP02_BROWSER_HARNESS=true DATABASE_URL='<runtime-url>' ../.venv/bin/python -m tests.browser_server

# computorium/frontend
WP07_LIVE_API_TESTS=1 npm test -- tests/artifacts.spec.ts
npm audit --omit=dev --audit-level=low
```

For the separately verified snapshot demonstration, first seed a fresh database with `--attempts`. Run `seed_artifacts --snapshots` with the explicitly opted-in runtime and filesystem environment. The fixture binds source A and its valid PNG, then stages source B as an unattached newer snapshot. The dry-run inventory identifies that unattached object. The typed compatibility and schema-2 vectors are in [wp06_artifact_compat.json](../../../computorium/backend/tests/wp06_artifact_compat.json) and [wp07_artifact_golden.json](../../../computorium/backend/tests/wp07_artifact_golden.json).

## Remaining gates

Mounted Holon MinIO source establishes a potential store. A real scoped bucket identity, TLS, endpoint compatibility, conditional-create enforcement, backup/restore consistency and a scanner remain separate activation gates. Local storage tests and the S3 client test do not establish production readiness. The runtime remains storage-disabled by default. No shared deployment or Auth configuration changed. Execution, review, Worker registration, submission finalization and evaluation are later work. WP08 has not started. The owned browser and Django test servers, temporary database container and private fixture directories were removed after validation.
