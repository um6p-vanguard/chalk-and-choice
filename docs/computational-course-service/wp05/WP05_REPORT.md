# WP05 — Assessment Releases, Audiences, and Accommodations

**Product** · Computorium (working name)  
**Owner** · Vanguard Center  
**Date** · 27 November 2026  
**Classification** · Internal

## Result

Staff can bind a published course composition to an offering, build and freeze an explicit audience, distribute an exact assessment version, revise its delivery settings and manage recipient access. Learners see only their own visible assignments, with safe instructions and an effective deadline. The delivery interface is at `/computorium/delivery` and the learner interface is at `/computorium/releases`.

The service is **not yet a running assessment platform**. WP05 creates releases and recipient assignments. Attempts, submissions, grades, Judge runs, Holon Worker registration and production onboarding are outside this package.

## Implementation

| Area | Delivered |
| --- | --- |
| Schema | Seven new domain tables increase the model count from 30 to 37. Migration 0010 adds the tables and typed policy constraints. Migration 0011 adds offering composite foreign keys and lifecycle, history and audit guards. |
| Source definition | Bindings and releases pin course-owned content and its exact published assessment for a specific offering. Current reuse approval is required for new bindings and distribution. Both v1 and v2 are supported. |
| Audiences | Whole offering, section, group and learner set selectors resolve to a deduplicated set of current active enrollment periods. Staff scope precedes preview and pagination. |
| Distribution | One transaction checks both revisions, freezes the audience, appends release policy history and inserts the eligible snapshot through a single PostgreSQL statement. The command appends one audit receipt. |
| Recipients | Assignment section and revision are retained. Transfers preserve historic assignment and allow continued learner access while membership and enrollment are active. New eligibility requires an explicit add. Revocation is permanent for that release. |
| Policy revisions | The release retains exact authored source. Each revision records typed delivery fields and provenance. The computed window uses stored policy and UTC time at read. |
| Accommodations | Same-recipient append-only supersession with nondecreasing duration, deadline and attempt deltas. Effective learner and staff scheduling projections omit the reason code and confidential detail. |
| Authorization | Explicit instructor/administrator writes recheck current member and grant rows under locks. Graders and assistants need independent authority to manage delivery. Mentors have a safe title and window index scoped to their current groups. |
| Frontend | Production pages provide scoped offering and release selection, validated forms, explicit confirmation, audience preview, recipient pagination and safe learner detail. URL selection survives refresh. The existing theme is the only stored preference. |

Course administrators and offering-wide instructors can use all four selectors. Section instructors can use their sections and section-owned groups. Scoped staff see a release only when all its selectors are within their authority. They see only recipients with current enrollment in a granted section. Binding retirement and draft audience removal require offering-wide authority. Published instructions are shown through the existing safe Markdown renderer. Cancellation and archiving remove learner visibility.

The database checks eligibility at assignment and prevents changes under an already audited revision. PostgreSQL requires each release change to carry a policy snapshot and audit in the same transaction. Accommodation supersession preserves the exact earlier records. A future attempt must capture the effective policy at start and preserve its original deadline.

See the [delivery contract](../../../computorium/DELIVERY_CONTRACT.md) and [integration handoff](../../../computorium/INTEGRATION.md).

## Source and fixtures

Workspace HEAD is `1c0225f1eb5232d7e325cbdf610bfc0d8b17a6e2`. The tracked legacy tree was clean and the Computorium tree was already untracked. The preflight recorded a 192-file SHA-256 inventory and the two mounted Holon revisions. The service and docs remain unstaged. See [preflight](PREFLIGHT.md).

`seed_demo --delivery` extends the academic and authoring fixtures with releases keyed `binary-newton-101`, `binary-newton-201` and `binary-newton-legacy`. The first two share assessment v2 and use separate course-owned tagged compositions. The multi-course learner receives both. The third uses a schema-1 untagged WP03 composition and targets COMP101 section B. The COMP101 section-A release includes overlapping section and study group selectors. The input recipes and release identities are deterministic. Creation timestamps record the actual seed run.

Changed code paths are the new backend `delivery_models.py`, `delivery.py`, `delivery_api.py`, migrations 0010/0011, the delivery seeder and tests, and focused changes to the model registry, URL mounting and demo command. Frontend changes add the delivery and learner pages, components, stylesheet rules, navigation links and Chrome scenarios. Documentation updates cover the four existing service contracts and the new delivery contract and reports.

The two prior test assertions that enumerated allowed or excluded model names necessarily changed. The model allowlist adds exactly the seven requested entities. The earlier authoring test still proves that publishing definitions creates zero delivery rows, and it still forbids an attempt model. The test now verifies row absence instead of expecting delivery tables never to exist. The original 168-case baseline ran before these edits.

## Executed validation

| Check | Result |
| --- | --- |
| Unchanged WP04 backend baseline | **168 passed in 22.83 s** |
| Unchanged WP04 frontend baseline | Production build passed and **27 Chrome tests passed in 35.4 s** |
| Final backend | **186 passed in 43.40 s** with no skips. The total includes all 168 prior cases and 18 WP05 cases. |
| Final frontend | Production webpack, TypeScript, static generation and standalone build passed. **32 Chrome tests passed in 51.1 s** with no skips, including all 27 prior cases. |
| Fresh PostgreSQL install | Migrations 0001–0011 applied using the migrator. Runtime role seeded and served the synthetic delivery workflow. |
| Populated WP04 upgrade | Disposable WP04 baseline upgraded. The final migration regression applied 0010/0011 to populated 0009 schema, checked all enrollment values, all six WP03 hash vectors and both WP04 vectors. |
| Migration and Django checks | Second migrate had no work. `makemigrations --check --dry-run` found no changes. Django reported zero issues. |
| Runtime privileges | Actual runtime connection read delivery records. CREATE SCHEMA, CREATE TABLE and non-cascading DROP SCHEMA all failed with PostgreSQL 42501. |
| Files and public assets | 26 WP05 files checked for links, JSON and whitespace. The other 181 baseline files, including migrations 0001–0009, earlier WP documents and tracked legacy code, passed hash comparison. The 27 emitted public JS assets contained none of the tested marking, numeric answer, server configuration or disposable credential markers. |

PostgreSQL tests cover cross-offering IDs, authority and scope changes, audience union, empty snapshot rollback, transfer/withdrawal, current membership and Auth failure, frozen selectors, append-only records, accommodation privacy and supersession, typed offsets and schedule rules, command replay, wrong Origin, and hash preservation after a release change and cancellation. Five lock-wait cases observed actual blocking PostgreSQL sessions. They cover competing audience edits, schedule changes, additions, revocations and a course grant revoked while publication is waiting.

Chrome uses a production Next build and real Django/PostgreSQL. The identity lookup is synthetic. Separate intercepted requests exercise 401, 403 and 503. WP05 flow evidence includes bind, audience creation/preview/freeze, distribution, revision, accommodation, revocation, learner listing and refreshed detail. All eight publication digest and public checksum vectors also matched on the runtime database after Chrome. Chrome emitted the inherited NO_COLOR/FORCE_COLOR warning. Early verification caught fixture cardinality assumptions, test lock-order and request-client issues, ambiguous form labels and a brief list/detail overlap. Final results include the corrected checks and UI.

### Commands and environment

PostgreSQL **17.11**, Python **3.10.12**, Django **5.2.19**, DRF **3.16.1**, psycopg **3.3.9**, Node **22.22.0**, Next **16.4.6**, React **19.3.1**, TypeScript **7.0.2**, Playwright **1.65.1** and Chrome **153.0.8010.52**. Dependencies and infrastructure templates used the existing lockfiles and environment.

The container used tmpfs and loopback port 55439. The database initializer set up distinct migration and runtime credentials on the disposable instance. Commands below omit disposable passwords.

```sh
# Repository root, ONLY against the disposable instance
DATABASE_URL='<disposable-pytest-admin-url>' \
COMPUTORIUM_RUNTIME_TEST_DATABASE_URL='<disposable-runtime-url>' \
  computorium/.venv/bin/python -m pytest computorium/backend -q --tb=short

# computorium/backend with the existing test settings and migration URL
DJANGO_SETTINGS_MODULE=config.test_settings DATABASE_URL='<disposable-migrator-url>' \
  ../.venv/bin/python manage.py migrate --noinput
DJANGO_SETTINGS_MODULE=config.test_settings DATABASE_URL='<disposable-migrator-url>' \
  ../.venv/bin/python manage.py makemigrations --check --dry-run
DJANGO_SETTINGS_MODULE=config.test_settings DATABASE_URL='<disposable-migrator-url>' \
  ../.venv/bin/python manage.py check

# computorium/backend with the runtime URL
DJANGO_SETTINGS_MODULE=config.test_settings ALLOW_SYNTHETIC_DATA=true \
DATABASE_URL='<disposable-runtime-url>' ../.venv/bin/python manage.py seed_demo --delivery
WP02_BROWSER_HARNESS=true DATABASE_URL='<disposable-runtime-url>' ../.venv/bin/python -m tests.browser_server

# computorium/frontend, Node 22 on PATH
NEXT_TELEMETRY_DISABLED=1 npm run build
WP02_LIVE_API_TESTS=1 WP03_LIVE_API_TESTS=1 WP04_LIVE_API_TESTS=1 WP05_LIVE_API_TESTS=1 npm test
```

## Remaining platform gates

Validation used synthetic identities and local database roles. Live Auth and Redis, production routing/origins, portal owner registration, production migration, Worker/Judge, object storage and OpenShift are unexercised. Platform naming and deployment approvals remain separate. WP06 has not started. Playwright stopped its Next server, and the owned Django harness and tmpfs PostgreSQL container were removed after validation.
