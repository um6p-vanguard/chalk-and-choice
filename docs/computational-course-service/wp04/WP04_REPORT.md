# WP04 — Native Learning Outcomes and Criterion Mapping

**Product:** Computorium (provisional)  
**Owner:** Vanguard Center  
**Date:** 27 November 2026  
**Classification:** Internal — Vanguard Center  
**Status:** Implemented and locally validated; live onboarding remains gated. WP05 has not started.

## Result

Course-content drafts now support optional local learning outcomes and associations from published rubric criteria or whole task parts to one or more outcomes. The existing Next authoring page provides editing, ordering, removal, mapping and safe read-only coverage. Publishing freezes these rows in an explicit version-2 composition manifest. Published and retired rows reject direct ORM/SQL mutation. Original WP03 publication manifests, stored hashes and safe checksums remain exact; tagging an old publication requires a new draft/version.

Only **LearningOutcome** and **OutcomeMapping** were added: 28 → **30 domain models**, migrations 0001–0007 → **0001–0009**. No academic hierarchy, enrollment/history model, delivery model, scoring service, observation/evidence subsystem or external pedagogy integration was added.

## Source and baseline

The workspace HEAD remains `1c0225f1eb5232d7e325cbdf610bfc0d8b17a6e2`. Service, docs, policy and architecture files were already untracked. No staging or commit was performed; tracked legacy source remains clean. The shared Holon repository at `/home/jalal/Documents/SASE_INTRA/SASE_INTRA` remains at `f84d2d5eb2f17d6dc415684301fb4507d3128dd6`. Applicable instructions, policy v2.0, amended WP00 and prior reports/source were inspected as recorded in [PREFLIGHT.md](PREFLIGHT.md); no applicable AGENTS.md was found.

A 179-file pre-change SHA-256 inventory protected prior root documents, work packages and migrations. Before application changes, the unchanged WP03 backend passed **147 tests in 16.72 s**, the production build passed and **22 Chrome tests passed in 27.8 s**. Six actual WP03 canonical payloads, stored digests and public checksums were captured before changing manifest code. Their fixed hash vectors are now [wp03_golden.json](../../../computorium/backend/tests/wp03_golden.json).

The validation database was a new `postgres:17` container, `computorium-wp04-postgres`, on **127.0.0.1:55439**, with tmpfs storage and no shared volume. It contained separate owned databases `computorium_wp03_baseline`, `computorium_wp04_examples`, `computorium_wp04_browser` and the disposable pytest harness. Initialization, migration and runtime roles were separated. Synthetic central identity lookup was substituted only in tests; no real Auth Redis/session or learner data was used.

## Implementation

| Area | Change |
| --- | --- |
| `content_models.py`, `models.py`, migration `0008_native_outcomes` | Two native tables, composition `manifest_version` default 1, explicit ownership/provenance, uniqueness, positive ordering/revision, bounded nonblank fields and lookup indexes |
| Migration `0009_outcome_guards` | Composite same-composition outcome FK, immutable identity, draft-parent locks, published part/criterion membership and deferred no-orphan/publication guards |
| `outcomes.py` | Focused tag commands, deterministic leaf IDs, batch mapping, same-course independent clone, versioned canonical tags and privacy-safe authoring coverage |
| `authoring.py` | Existing command/audit/replay/revision transaction reused; actual current course-administration and approval rows locked/rechecked; compatible manifests and explicit clone policies |
| `outcome_api.py`, `author_api.py`, `author_urls.py` | Scoped typed routes, URL-bound child identity, bounded parsing, safe errors and explicit authorized draft editor projection |
| `outcome-editor.tsx`, `authoring.tsx`, stylesheet | Existing page extended with composition selection, outcome CRUD/order, multi-outcome mapper, whole-part distinction, safe coverage, read-only/clone actions and scoped refresh URLs |
| `outcome_examples.json`, `seed_outcomes.py`, `seed_demo --outcomes` | Separate deterministic synthetic v2 publications; original WP03 examples untouched |
| Tests and hash vectors | PostgreSQL/API/authorization/concurrency/upgrade/hash/privacy regressions and five additional Chrome cases |

Full methods, schemas, limits, projections and clone behavior are in [AUTHORING_CONTRACT.md](../../../computorium/AUTHORING_CONTRACT.md). The [README](../../../computorium/README.md), [API contract](../../../computorium/API_CONTRACT.md) and [integration handoff](../../../computorium/INTEGRATION.md) are updated.

### Database integrity

LearningOutcome belongs to exactly one composition and has a local case-preserved code, nonblank statement, positive unique position and central-ID-bound author. Code uniqueness is per composition; equal codes carry no cross-course equivalence. OutcomeMapping is unique by `(content_version,task_part,criterion_key,outcome)` and references the same-parent outcome through a composite FK.

All outcome/mapping INSERT/UPDATE/DELETE operations lock/check the parent and require `draft`. Identity/provenance fields cannot move to another parent or actor. Published/retired nested changes fail even through raw SQL. Mapping checks require an included **published** assessment part and either an exact frozen rubric key or exactly `__part__`. Existing WP03 composite curriculum constraints continue to enforce source-library context. Deferred ContentAssessment guards prevent removing/changing membership while leaving mappings stranded, while permitting transactional replacement with identical membership. Publication independently validates the complete graph.

The parent composition revision controls every mutation; a batch association increments it once and commits one audit. Each outcome command validates bounded typed input, request UUID and reason. Replay checks current authority before returning the existing result. Failure rolls back tag rows, composition revision and audit together. Curriculum-root serialization and actual grant-row rechecks prevent stale author/course-admin authority after lock waits; active membership and reuse approval are also rechecked under locks.

### Immutable representation and privacy

Manifest representation 1 preserves the WP03 shape: it omits both tag fields and a public version marker. Existing stored digests are never rewritten. New tag commands select representation 2, retained even if all draft tags are later removed. Schema 2 adds sorted outcomes and mappings, exact references and local author provenance to the previous composition manifest. Revisions and timestamps remain outside the canonical payload. Retirement changes availability only.

Ordinary authenticated reads use current curriculum and academic scope, omit private criterion metadata/associations **before list counts/pagination**, and never expose marking contracts, hidden answers or private full hashes. The explicit `projection=editor` requires combined current **draft** write permission and exposes only private stable keys with generic labels, never private descriptions/answers. Safe coverage stays separate even while an authorized editor selects private keys. The public checksum hashes only the safe projection; a private-only association does not change it.

The guided same-course clone explicitly copies independent draft tags (`copy_outcomes:true`). Generic WP03 clone defaults to no tags. Cross-course clone requires current authorization/approval in both courses, rejects tag copying and creates a destination-owned numbered draft with no parent lineage across courses, no local tags and the same selected published content references. No equivalence, mastery transfer, learner state or extra score is implied.

## Synthetic examples and reproducibility

`seed_demo --outcomes` first loads the earlier fixtures, then creates a **new** assessment v2 and tagged composition v2 for each course. It refuses existing principal/tag history. Original published v1 questions, assessment, resources and compositions are untouched. Newton's numeric policy and all scores remain unchanged; the new assessment maximum is still **10.0000**, five points per part.

| Course | Local outcomes and associations |
| --- | --- |
| COMP101 | `LO-BINARY-REASONING`: loop_invariant, implementation, boundaries. `LO-NEWTON-ROBUSTNESS`: convergence_criterion, numerical_tolerance, failure_handling. |
| COMP201 | Different local goals: `LO-ALGORITHM-CORRECTNESS` → binary-search `__part__`; `LO-NUMERICAL-REASONING` → Newton numerical_tolerance. Same published assessment and question UUIDs; separate composition/outcome/mapping rows. |

Independent fresh seeds in `computorium_wp04_examples` and `computorium_wp04_browser` matched the full new canonical digests and public checksums, while all six legacy vectors verified in both databases. The browser journey later edited new clones, leaving these published vectors unchanged. Fixed expected vectors are in [wp04_golden.json](../../../computorium/backend/tests/wp04_golden.json).

| Course | Authoritative schema-2 SHA-256 | Public checksum |
| --- | --- | --- |
| COMP101 | `8fe8094b6703229d1e6c4a6970eaeddc678e79aa12811448c3dcee4a39c61cc3` | `18ecff85132b24a23e99c29933d92005eb97739cce2ee0b816066ddeb959d36b` |
| COMP201 | `133c919eb7b50d563b31eff0d730fcc3618e3d4113bbadaae503c9d06d1255ef` | `ebb4763568ddc0bec4620b05f0f9fde20e7993e58a5d10a2c869c36ef82a22f9` |

## Executed validation

| Check | Actual result |
| --- | --- |
| Final complete backend suite | **168 passed in 21.79 s**, no skips or pytest warnings; includes all 147 prior test cases and 21 new parameterized cases |
| Production Next build | Webpack/TypeScript/static generation/standalone output passed after final UI changes |
| Full Chrome suite | **27 passed in 34.5 s**, no skips; all 22 previous browser cases unchanged plus two real new workflows and three intercepted outcome error states |
| Fresh migration | 0001–0009 applied successfully with the separate migrator role |
| Populated WP03 upgrade | Actual baseline database upgraded with original six payloads/stored digests/public checksums unchanged; historical-model migration regression also preserves a genuine v1 manifest and five enrollments |
| Repeat migrate/model consistency | No migrations to apply; `makemigrations --check --dry-run` reports no changes |
| Runtime privilege check | Actual restricted connection used in full suite; both seeded runtime connections report no database/schema CREATE. CREATE TABLE, CREATE SCHEMA and non-cascading DROP SCHEMA fail with PostgreSQL 42501; DROP was explicitly checked on a final fresh migrated `computorium_wp04_permissions` database |
| Independent deterministic seeds | Two databases match both new vectors and all legacy vectors |
| Django/dependency checks | Django zero issues; pip no broken requirements; production npm audit **0 vulnerabilities** |
| Public bundle check | All 24 emitted public JS assets contain none of the private rubric test sentinel, disposable credentials or server configuration/credential markers checked |
| Boundary/protection | Exact domain allowlist contains 30 models; only two new domain tables. All 27 WP04 files (14 modified, 13 added) pass JSON/link/whitespace checks. The other 165 baseline files, including root/prior WP docs and migrations 0001–0007, and tracked legacy source remain unchanged |

Backend coverage includes draft-parent immutability, scoped foreign/search/count reads, cross-parent membership and exact key failures, atomic membership rollback, same/cross-course clones, all six rubric keys, unchanged numeric contracts/maximums, request replay/conflict/stale revision, typed API and URL binding, frozen API writes, private projections/checksums, combined grant loss/downgrade/approval loss, and pending-writer grant revocation observed with real PostgreSQL blocking locks. The negative DDL/runtime checks are executed, not skipped.

Chrome exercised create/edit/reorder, atomic mapping to two outcomes, named/whole-part distinction, confirmed removal, publication/read-only display, independent same-course clone, empty-tag cross-course reuse, isolation, direct refresh, theme and 401/403/503 behavior. Requests went to real Django/PostgreSQL through the existing guarded HTTP proxy; only central identity was synthetic. Three error cases deliberately intercepted HTTP responses. No private marking entered localStorage/sessionStorage; only `holon-theme` persisted in the appearance test.

**Prior-test adjustment:** WP03's future-model denylist explicitly prohibited the two models now required by WP04. Only those names were removed from that denylist, and a stronger assertion verifies the unchanged untagged reuse workflow creates neither outcome nor mapping rows. The exact model-boundary allowlist was extended by those two names. All other earlier test assertions/fixtures and every existing browser case remain unchanged. Thus the prior **cases** all pass, but it would be inaccurate to claim every previous test file is byte-identical. The 147-case preflight baseline was run before these adjustments.

Development validation initially exposed two test snapshots read from stale in-memory parent objects after command writes. Those tests now refresh the parent before recording revision/checksum expectations; the final full suite passes. An initial harness restart encountered the already-running WP03 baseline harness on port 8010; that owned process was stopped before starting the new fixture harness. No test was disabled to obtain the final result. Chrome emitted only the inherited `NO_COLOR`/`FORCE_COLOR` warning. pip emitted a read-only cache warning and completed successfully. No backend/build failure remains unresolved.

### Commands and environment

Executed host versions: Python **3.10.12**, Django **5.2.19**, DRF **3.16.1**, psycopg **3.3.9**, PostgreSQL **17.11 (Debian 17.11-1.pgdg13+2)**; Node **22.22.0**, Next **16.4.6**, React **19.3.1**, TypeScript **7.0.2**, Playwright **1.65.1**, Google Chrome **153.0.8010.52**. Existing dependency locks were unchanged.

Invocation forms below match the executed commands, with disposable URL passwords represented by placeholders. Set Node 22 and the service venv on PATH. The README documents initialization and harness opt-in. Commands never use a production URL.

```sh
# Repository root; privileged test harness only creates its disposable test DB.
DATABASE_URL='postgresql://postgres:<test-password>@127.0.0.1:55439/computorium_harness' \
COMPUTORIUM_RUNTIME_TEST_DATABASE_URL='postgresql://computorium_app:<runtime-password>@127.0.0.1:55439/computorium_wp04_examples' \
computorium/.venv/bin/python -m pytest computorium/backend -q --tb=short

# computorium/backend; fresh database, migration role first, runtime role second.
DATABASE_URL='<loopback-migrator-url>' DJANGO_SETTINGS_MODULE=config.test_settings \
  ../.venv/bin/python manage.py migrate --noinput
DATABASE_URL='<loopback-runtime-url>' ALLOW_SYNTHETIC_DATA=true DJANGO_SETTINGS_MODULE=config.test_settings \
  ../.venv/bin/python manage.py seed_demo --outcomes
WP02_BROWSER_HARNESS=true DATABASE_URL='<loopback-runtime-url>' \
  ../.venv/bin/python -m tests.browser_server

# computorium/frontend, same-origin public build configuration
NEXT_TELEMETRY_DISABLED=1 npm run build
WP02_LIVE_API_TESTS=1 WP03_LIVE_API_TESTS=1 WP04_LIVE_API_TESTS=1 npm test
npm audit --omit=dev --audit-level=low

# Migration/runtime URLs as above; manage.py commands from backend.
../.venv/bin/python manage.py migrate --noinput
../.venv/bin/python manage.py makemigrations --check --dry-run
../.venv/bin/python manage.py check
../.venv/bin/python -m pip check
```

## Limits and next gates

Local validation covers source, PostgreSQL and production-build browser behavior with synthetic identity. Current live Auth cookie login/logout/expiry, exact production ingress/origin/CSRF behavior, portal owner/catalog registration, image scanning/OpenShift arbitrary UID and actual deployment remain unexercised. No shared Auth Redis, Holon Worker/task queue, Judge, object storage, real production database or institutional source was contacted. Names/routes remain provisional. See the [integration handoff](../../../computorium/INTEGRATION.md) before any separately authorized onboarding.

WP04 ends here. No release/audience/recipient, attempt/evaluation, score/gradebook, observation/mastery/recommendation, graph/prerequisite engine, external identifier/feed/adapter or LST compatibility is implemented. Native outcomes are optional local authoring metadata. The existing worker and legacy Flask app remain untouched.

After validation, the owned Django harness and tmpfs PostgreSQL container were stopped; Playwright closed its own Next server. A final new tmpfs instance was initialized/migrated solely to confirm runtime schema-drop denial, then also removed. No live registration or deployment is enabled.
