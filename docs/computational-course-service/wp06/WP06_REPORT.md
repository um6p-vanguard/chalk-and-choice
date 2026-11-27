# WP06 — Assessment Drafts, Numbered Attempts and Immutable Submission

**Product** · Computorium (working name)  
**Owner** · Vanguard Center  
**Date** · 27 November 2026  
**Classification** · Internal

## Result

An entitled learner can open the assigned assessment workspace at `/computorium/releases/{releaseId}`, start or resume a numbered attempt, save typed answers through Django, review them and submit once. Refresh resolves the same attempt from its URL. The submitted view shows retained answers, a receipt and **Awaiting evaluation**. A release with any code, file or plot part displays an unavailable state until the artifact contract is implemented.

Two native tables increase the domain count from 37 to 39. Migration 0012 creates AssessmentAttempt and AttemptResponse. Migration 0013 adds offering composite foreign keys, pinned source checks, draft-only response guards, append-only submission history and same-transaction audit checks. Existing AuditEvent rows provide replay receipts. Evaluation, scoring, code execution, artifact storage and Worker/timeout scheduling remain outside WP06.

## Contract decisions

| Decision | Behavior |
| --- | --- |
| Start and resume | An active assignment with current service membership and enrollment permits an eligible start. Scheduled and open releases use the same derived window. A live draft takes precedence over numbering a new attempt. |
| Clock and numbering | The server includes opening and excludes closing and deadline equality. It captures the earlier of duration and effective absolute close. Every start consumes one number, including abandonment. Cooldown starts at submission or the captured deadline. |
| Closure, cancellation and archive | Closure stops new starts. An eligible current draft can still save and submit by its captured deadline. Cancellation and archiving stop draft writes and retain the work. Current eligibility is required to read history. |
| Transfers and later policies | The original section remains on the attempt. Later releases, schedules, compositions and accommodations each keep their own history. Delivery policy changes apply to future starts, while the stored attempt deadline and policy remain pinned. |
| Response format | Decimal numeric, opaque MCQ and multi-select, bounded text, and shaped structured data are supported. A persisted blank differs from a missing response. Required parts must be present and valid. |
| Submission | The transaction checks current access, the captured time limit and the draft revision, then computes the canonical response digest and freezes the attempt. Optional missing answers are omitted. |
| Expiry and handoff | Expiry is derived from the stored deadline. The existing draft stays in history. A submitted row and digest are the durable unprocessed submission for later reconciliation. |

Before opening, the assigned learner receives outline metadata and eligibility. Question prompts and choices are withheld until the open window or an eligible resume. The API uses current parent-first scope and has no staff attempt reader. Actual content/assessment versions, composition schema 1 or 2, release revision and effective accommodation are relational pins. Private marking, answer keys, authoritative content hashes and private rubric data are outside the learner projection. See the [versioned attempt contract](../../../computorium/ATTEMPT_CONTRACT.md).

## Source and fixtures

Workspace HEAD is `1c0225f1eb5232d7e325cbdf610bfc0d8b17a6e2`. **Computorium, the project docs, architecture and policy remain untracked.** Create a reviewed Git checkpoint before relying on the workspace as a versioned baseline. No stage, reset or commit was authorized or performed. The mounted Holon root and Auth revisions and the original 207-file inventory are recorded in [PREFLIGHT.md](PREFLIGHT.md).

Changed paths include the new backend attempt models, response validation, commands, API and tests. The model registry, URL mounting, assigned-release eligibility projection and synthetic demo command are extended. The frontend adds the nested assessment workspace, links from the existing release detail, response controls, retry/revision handling and Chrome coverage. The application uses the existing same-origin API client, cookie/CSRF behavior and theme. Work-package documentation and the README, API, delivery and integration contracts describe the extension.

The two prior backend assertions that excluded future attempt tables were updated for the new model boundary. The model allowlist gains exactly the two requested entities. The authoring regression still verifies that publishing source creates zero attempt or response rows. All other preceding test files and migrations 0001–0011 retain their source content.

`seed_demo --attempts` builds on the original fixtures and publishes a separate **Response practice** assessment reused in COMP101 and COMP201. COMP101 section A references an untagged composition and a 60-minute policy. COMP201 references a tagged course composition and applies an accommodation to the multi-course learner, yielding 45 minutes and a higher allowance. COMP101 section B keeps its separate earlier assignment. Original WP03/WP04 publication hashes remain verifiable.

## Executed validation

| Check | Actual result |
| --- | --- |
| Unchanged WP05 baseline | **186 backend tests in 42.78 s**, production build passed, **32 Chrome tests in 50.9 s** |
| Complete WP06 backend | **218 passed in 69.33 s** with no skips, covering all 186 prior cases and 32 WP06 cases. |
| Production frontend | Final webpack, TypeScript and standalone Next build passed. **38 Chrome tests passed** across the two fixture sets. The 32 prior cases passed in 51.8 s and the six WP06 cases passed against the final build in 4.6 s. |
| Fresh migration and seed | Migrations through 0013 applied by the migrator. Runtime-role `seed_demo --attempts` and real learner writes succeeded. |
| Populated WP05 upgrade | Applied 0012/0013 to the actual WP05 baseline database. The executable migration case compares every release, enrollment and audit row across 0011→0013. |
| Repeat and consistency | Second migrate did no work. `makemigrations --check --dry-run` reported no changes. Django reported zero issues. |
| Source preservation | Six WP03 and two WP04 digest/checksum vectors matched after submission. All 27 WP06 files passed link, JSON and whitespace checks. The other 194 baseline files, including all prior migrations and WP reports, matched their starting SHA-256 hashes. All 28 public JavaScript assets passed the credential and private fixture marker scan. |
| Runtime privileges | Actual restricted runtime connection read the submitted record. CREATE SCHEMA, CREATE TABLE and non-cascading DROP SCHEMA each failed with PostgreSQL 42501. |

PostgreSQL cases cover start and save replay, competing starts, save versus submit, blocked-row revocation, foreign parent and part IDs, submitted row immutability, before-opening privacy, cutoff and cooldown equality, attempt limits, cancellation and archiving, accommodation and version pins, transfer and membership loss, format and request bounds, and upgrades with concrete publication hash vectors.

Chrome exercised all five supported input types, refresh and resume, history, exact receipt state, two-tab conflicts, unsupported artifact questions and `holon-theme`. Browser API responses were real Django/PostgreSQL with synthetic session lookup. Only the independent 401/403/503 cases intercepted error responses. Development runs caught an existing browser fixture composition number collision and a missing imported test fixture dependency. The seeder now allocates the next version number and the fixtures are wired correctly. Chrome printed the inherited NO_COLOR/FORCE_COLOR warning.

### Reproduction

PostgreSQL **17.11**, Python **3.10.12**, Django **5.2.19**, DRF **3.16.1**, psycopg **3.3.9**, Node **22.22.0**, Next **16.4.6**, React **19.3.1**, TypeScript **7.0.2**, Playwright **1.65.1** and Chrome **153.0.8010.52**. Validation used the `computorium-wp06-postgres` PostgreSQL 17 tmpfs container on loopback port 55439. The following commands omit disposable credentials.

```sh
# Repository root, with disposable test database creation and actual runtime URLs
DATABASE_URL='<test-admin-url>' COMPUTORIUM_RUNTIME_TEST_DATABASE_URL='<runtime-url>' \
  computorium/.venv/bin/python -m pytest computorium/backend -q --tb=short

# computorium/backend, initialize an owned disposable database first
DJANGO_SETTINGS_MODULE=config.test_settings DATABASE_URL='<migrator-url>' \
  ../.venv/bin/python manage.py migrate --noinput
DJANGO_SETTINGS_MODULE=config.test_settings DATABASE_URL='<migrator-url>' \
  ../.venv/bin/python manage.py makemigrations --check --dry-run
DJANGO_SETTINGS_MODULE=config.test_settings DATABASE_URL='<migrator-url>' \
  ../.venv/bin/python manage.py check
DJANGO_SETTINGS_MODULE=config.test_settings ALLOW_SYNTHETIC_DATA=true DATABASE_URL='<runtime-url>' \
  ../.venv/bin/python manage.py seed_demo --delivery
WP02_BROWSER_HARNESS=true DATABASE_URL='<runtime-url>' ../.venv/bin/python -m tests.browser_server

# computorium/frontend with Node 22, against the above --delivery fixtures
NEXT_TELEMETRY_DISABLED=1 npm run build
WP02_LIVE_API_TESTS=1 WP03_LIVE_API_TESTS=1 WP04_LIVE_API_TESTS=1 WP05_LIVE_API_TESTS=1 \
  npm test -- --grep-invert WP06

# Add the WP06 fixtures in computorium/backend, or seed a fresh DB with --attempts
DJANGO_SETTINGS_MODULE=config.test_settings ALLOW_SYNTHETIC_DATA=true DATABASE_URL='<runtime-url>' \
  ../.venv/bin/python manage.py seed_attempts

# computorium/frontend with the WP06 fixtures
WP06_LIVE_API_TESTS=1 npm test -- tests/attempts.spec.ts
```

## Remaining gates

Live Auth, actual Redis sessions, production origins and route ownership, provisioning registration and deployment remain unexercised. Future work must review artifact-backed responses, expiry reconciliation and deduplicated evaluation handoff before platform onboarding. WP07 and WP08 have not started. The production Chrome server, synthetic Django harness and disposable PostgreSQL instance were stopped after verification.
