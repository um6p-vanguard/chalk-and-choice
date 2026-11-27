# WP03 — Immutable content authoring and granular rubrics

**Date:** 25 November 2026  
**Owner:** Vanguard Center  
**Result:** Implemented and locally validated. Live Holon onboarding/deployment remains disabled and unverified. WP04 has not started.

Computorium now supports reusable question drafts, exact published assessment assemblies with granular rubric criteria, safe versioned resources and immutable catalog-course compositions. Explicit curriculum authors/publishers operate through the Next.js authoring page and typed Django APIs. Publishing creates definitions only: no release, enrollment, learner attempt, execution or grade is created.

The [preflight](PREFLIGHT.md), [runbook](../../../computorium/README.md), [authoring schema/route/action contract](../../../computorium/AUTHORING_CONTRACT.md), [academic contract](../../../computorium/API_CONTRACT.md) and [integration plan](../../../computorium/INTEGRATION.md) provide the working interfaces and remaining platform gates. Names/prefixes remain provisional.

## Starting state and changed paths

HEAD remains `1c0225f1eb5232d7e325cbdf610bfc0d8b17a6e2`. Existing service/docs were untracked and tracked source was clean. A versioned Git checkpoint was recommended; no commit/stage/reset was performed. A 161-file starting fingerprint manifest protects existing work. All **85 pre-existing files outside computorium/**, including Flask, root policy/architecture and WP00/WP01/WP02 documents, remain unchanged. Existing migrations 0001–0005 are unchanged. No applicable repository/ancestor AGENTS.md or delegation requirement was found.

Thirteen existing service files were extended and eighteen new files added, including this report:

| Paths | Delivered change |
| --- | --- |
| New `backend/foundation/content_models.py`, extended `models.py` | Eleven native authoring models following the existing record/identity conventions; 28 total domain models |
| New `migrations/0006_immutable_authoring.py`, `0007_publication_guards.py` | Additive tables, uniqueness/checks/composite FKs, frozen roots/children, rubric checks, audited lifecycle and author eligibility revocation |
| New `content_contracts.py` | Versioned, bounded authoring grammar and strict finite decimal/rubric validation; no learner response evaluation |
| New `authoring.py` | Explicit current grants/course policy, root/record locks, draft/clone/publish/retire, canonical manifests, safe projections and audited idempotent commands |
| New `author_api.py`, `author_urls.py`, extended `config/urls.py` | Typed bounded JSON APIs, scoped lists/details, separate private marking and focused grant/reuse/lifecycle endpoints |
| New commands `bootstrap_curriculum.py`, `seed_authoring.py`; extended `seed_demo.py` | Audited operator bootstrap; atomic deterministic synthetic publication recipes without delivery effects |
| New `fixtures/content_examples.json` | Binary search, Newton, named criteria, safe reading and explicit two-course reuse recipe |
| New `tests/test_authoring.py`; extended model-boundary test | 42 additional PostgreSQL/API/contract/concurrency/upgrade cases; exactly the permitted model subset remains enforced |
| New frontend `app/authoring/page.tsx`, `components/{authoring,content-preview}.tsx`, `tests/authoring.spec.ts` | Functional authoring, exact score totals, Markdown/math/code preview, clone/edit/resource/composition and permission/error browser journeys |
| Extended frontend layout/CSS/API client/package files/tsconfig | Namespaced navigation, safe error detail, exact locked render dependencies and ES2020 BigInt arithmetic for decimal totals |
| New `AUTHORING_CONTRACT.md`; updated README/API_CONTRACT/INTEGRATION; WP03 preflight/report | Complete working contract, local setup/testing and explicit unverified platform boundary |

## Model and contract decisions

Curriculum is a source library, independent of Course/Offering. CurriculumAuthorGrant gives explicit author/publisher scope; CourseCurriculum gives explicit course reuse approval. QuestionVersion uses the WP00 `(curriculum,stable_key,number)` family, so no duplicate QuestionDefinition tree is introduced. AssessmentDefinition owns assessment numbering. TaskPart pins an exact published QuestionVersion and ordered named rubric criteria. CourseContentVersion owns the destination catalog course and approved curriculum; ContentAssessment/ContentResource pin exact published members.

InstructionalResource adds a draft/published/retired lifecycle to the WP00 versioned resource fields so it can use the same focused editing/publication workflow. Only safe text/Markdown or an allowlisted HTTPS reference is supported; URLs are never fetched. The common `digest` column stores the course composition's manifest digest as well as source hashes, avoiding duplicate hash columns. Artifact/test-suite fields and all outcome/delivery placeholders are intentionally absent.

There is no author power from educator/service_admin/SuperUser alone. Curriculum creation/first publisher requires the explicitly audited operator command; subsequent grant changes require a publisher and disallow self-grants. Composition publication requires both curriculum publisher and current course administration plus active reuse approval. A course administrator without a curriculum grant cannot edit shared source; an author without course administration cannot approve reuse or publish that course's composition.

Author eligibility loss revokes curriculum grants in the same membership/provisioning transaction. Restoration never reopens old rows. Course reuse revocation blocks future authoring/publication, while earlier immutable versions remain retained/readable under current scope. Controlled composition retirement remains possible with current publisher/course administration even after approval revocation.

The library root serializes version allocation and graph publication. Authorizing grants are rechecked with a fresh snapshot and locked after root acquisition, so revocation while a write waits cannot authorize stale work. Existing active membership/revisions and scoped course roots are checked transactionally. Identical request UUID/body retries replay one result; changed payloads or competing revisions return safe 409. Every committed change is reasoned/audited and rolls back as a unit.

## Grammar, privacy and database enforcement

All ten requested question kinds have explicit version-1 authoring validation. Code contracts declare language/capability and IO/function/class interface metadata. Numeric contracts distinguish exact/decimal/tolerance, bounded decimal answers/tolerances, units and explicit nonfinite rejection. Structured contracts bound rank/shape/dtype/size/comparator. MCQ policies use stable opaque IDs and explicit private correctness/partial credit; short answers require manual or deterministic normalization policy. Artifact kinds contain safe type/size metadata and manual policy only.

Automatic code intent may be saved in a draft, without invented harness metadata. Publication explicitly rejects it pending later frozen private storage/test/runtime contracts. Manual code publication requires a normalized all-manual rubric; assessment parts use the same criterion keys with their own exact weights. Nothing executes code, evaluates learner responses or claims a working Judge.

Rubrics require unique stable criterion keys, names/descriptions, finite bounded decimal-string points, feedback policy and evaluation type. Criteria sum exactly to part maxima; parts sum exactly to assessment maximum. `__part__` is reserved for later whole-part mapping, not an actual criterion/outcome row. Request JSON has a bounded 64 KiB parser and rejects duplicate keys, deep/malformed JSON and nonfinite constants; nested contracts are bounded to 32 KiB. The [schema contract](../../../computorium/AUTHORING_CONTRACT.md) gives every field, limit and supported policy.

| Database boundary | Enforcement |
| --- | --- |
| Version identity | Unique family/version numbers, positive versions/revisions, immutable curriculum/family/parent ownership and consistent parent lineage |
| Exact graph parentage | Composite `(id,curriculum_id)` FKs for assessment definitions, parts, composition assessment/resource memberships; exact published references required |
| Scores/rubrics | Finite nonnegative bounded numeric columns; PostgreSQL criterion structure/key/type/weight checks and exact part totals; publication-time assessment sum/reference check |
| Published immutability | Published/retired QuestionVersion, AssessmentVersion, InstructionalResource and CourseContentVersion payload UPDATE/DELETE fail; nested TaskPart/ContentAssessment/ContentResource edits lock/check parent and fail after publication |
| Controlled lifecycle | Only published→retired availability change is allowed; payload/digest/publisher/time stay fixed; matching publication/retirement audit must be visible as part of the current uncommitted transaction, including savepoints |
| Grants/history | Explicit eligible staff required, live grant/approval uniqueness, immutable revocation history and no deletion/revival; role loss appends audit and revokes authors |
| Course reuse | Active approval required for new compositions/publication; course and source roots remain immutable; cross-course reuse creates another destination composition |

The authoritative SHA-256 manifest uses sorted compact UTF-8 JSON with nonfinite values prohibited and decimal scores serialized to four places. It pins exact version IDs/digests, ordered parts/members, contracts and course ownership; mutable availability/revisions/timestamps are excluded. Retirement preserves the original digest. Stable child UUIDs derive from version ID and stable part/member identity. Six deterministic fixture root IDs/hashes were compared across independently seeded databases and matched exactly.

Ordinary read projections are explicit allowlists. They omit marking contracts, private criteria and full hashes over private answer spaces. A distinct public checksum hashes only safe content. Separate question/assessment marking routes additionally require a named authorized course and active reuse approval. Students have no authoring access before a delivery entitlement exists. The client loads existing private marking/full draft rubrics only through those authorized views; it never stores marking or sessions in localStorage. Markdown skips HTML, code is formatted without execution and KaTeX disables trust with bounded expansion.

## Executed validation

The environment used a new PostgreSQL **17.11** container (Debian 17.11-1.pgdg13+2), loopback 55439, tmpfs and no shared volumes. The suite created its own `test_computorium_harness` database. Separate initialized databases exercised restricted migration/runtime roles, seeding and browser workflows. Each full browser run used a fresh database; no prior synthetic history was overwritten for retries.

Versions: Python 3.10.12; Django 5.2.19; DRF 3.16.1; psycopg 3.3.9; Node 22.22.0; Next.js 16.4.6; React 19.3.1; TypeScript 7.0.2; Playwright 1.65.1; Chrome 153.0.8010.52. New exact dependencies are react-markdown 10.1.0, remark-math 6.0.0, rehype-katex 7.0.1 and KaTeX 0.19.1, with a lockfile override applying the patched KaTeX to transitive renderers.

| Check | Executed result |
| --- | --- |
| Unchanged WP02 backend baseline | **105 passed in 8.59 s**, no skips, including the actual runtime-role connection |
| Unchanged WP02 frontend baseline | Production build passed; **17 Chrome tests passed in 21.3 s** |
| Final complete backend suite | **147 passed in 16.34 s**, no skips/warnings; all WP01/WP02 regressions included |
| Final production build | Webpack, TypeScript, static generation and standalone output passed with `/authoring` under the configured basePath |
| Final complete Chrome suite | **22 passed in 28.2 s**, no skips: eight real Django/PostgreSQL workflows plus fourteen explicit intercepted state/theme regressions |
| Migration/system checks | Fresh 0001–0007 migration succeeds, populated WP02 upgrade retains academic rows, second migrate has no work, makemigrations check finds no changes, Django check finds zero issues |
| Privilege/seed checks | Restricted runtime role cannot CREATE TABLE/DATABASE or TRUNCATE; actual runtime-role synthetic publication succeeds; six authoritative fixture hashes match across two databases |
| Dependency checks | pip check: no broken requirements; final npm audit: **0 vulnerabilities** |
| Integrity/static checks | Prior protected hashes, changed Markdown links/JSON/whitespace, public asset credential markers and unchanged tracked source checked before handoff |

Final command forms, with disposable credentials represented by descriptive environment variables:

```sh
# computorium/backend — never point the harness at shared/production data.
DATABASE_URL="$WP03_HARNESS_DATABASE_URL" \
  COMPUTORIUM_RUNTIME_TEST_DATABASE_URL="$WP03_RUNTIME_DATABASE_URL" \
  ../.venv/bin/python -m pytest -q --tb=short

DATABASE_URL="$WP03_MIGRATION_DATABASE_URL" DJANGO_SETTINGS_MODULE=config.test_settings \
  ../.venv/bin/python manage.py migrate --noinput
DATABASE_URL="$WP03_MIGRATION_DATABASE_URL" DJANGO_SETTINGS_MODULE=config.test_settings \
  ../.venv/bin/python manage.py makemigrations --check --dry-run
DATABASE_URL="$WP03_RUNTIME_DATABASE_URL" DJANGO_SETTINGS_MODULE=config.test_settings \
  ../.venv/bin/python manage.py check
../.venv/bin/python -m pip check

# Fresh explicitly initialized browser database, runtime DML role:
DATABASE_URL="$WP03_BROWSER_DATABASE_URL" DJANGO_SETTINGS_MODULE=config.test_settings \
  ALLOW_SYNTHETIC_DATA=true ../.venv/bin/python manage.py seed_demo --authoring
WP02_BROWSER_HARNESS=true DATABASE_URL="$WP03_BROWSER_DATABASE_URL" \
  ../.venv/bin/python -m tests.browser_server

# computorium/frontend, Node 22 on PATH, production browser origins empty:
NEXT_TELEMETRY_DISABLED=1 npm run build
WP02_LIVE_API_TESTS=1 WP03_LIVE_API_TESTS=1 NEXT_TELEMETRY_DISABLED=1 npm test
npm audit --json
```

The unchanged one-shot initializer prepared each named service database/role before migrations; migration credentials were kept separate from runtime/browser processes. `computorium_wp03_final` held the final browser run. The runbook gives the full setup, fresh naming, bootstrap and cleanup procedure. Images/OpenShift/real edge CSP and live Auth were not qualified by these commands.

After validation, Playwright closed its frontend server, the guarded Django harness was stopped and the disposable PostgreSQL container was removed with its tmpfs databases. No synthetic session service or test database daemon remains running. All 31 added/changed files passed document/JSON/whitespace checks; all 85 protected prior files and five prior migrations remained unchanged, and private configuration markers were absent from public bundles.

Backend assertions include draft/edit/publish/clone/retire immutability; direct SQL/ORM root/child rejection; repeated/competing publish and edit conflicts; cross-course reuse/nested parent denial; separate author/course/service authority; grant/course approval revocation; role loss/reupgrade; malformed numeric/structured/MCQ/rubric/oversized JSON; automatic code denial; private-answer/public-checksum separation; populated upgrade and deterministic fixture behavior. The lock-wait test uses real concurrent PostgreSQL sessions to revoke a grant before a waiting author can write.

The new Chrome journey creates and edits a manual-code draft, validates math/code preview, publishes it, assembles an exact assessment, clones/edits/publishes the assessment and a safe resource, composes a course-owned bundle, clones/edits/publishes the composition, clones/retires the question and verifies its unchanged public checksum. It checks invalid totals, safe HTML handling, private marking scope, theme/storage and refresh. A further journey exercises numeric tolerance rejection and numeric/MCQ publication without private-answer preview leakage. No HTTP business response is mocked in these journeys; the proxy only forwards to the real local API.

Development failures were corrected before the final runs: a test helper's kind argument collision; a savepoint-sensitive audit transaction check; the explicit fixture test-module guard; transaction-cached activity polling replaced by live blocking-lock inspection; and a JSX closure/target setting for exact arithmetic. Initial nested KaTeX dependencies had four low advisories; the scoped patched-version override removed them. No unresolved failed test is reported as passing.

## Real versus synthetic capabilities and next gates

**Real locally:** PostgreSQL DDL/constraints/transactions/locks, schema upgrades, role separation, authoring services/APIs, canonical immutable publication, Next production output and Chrome workflows. **Synthetic only in tests:** central session identity lookup and the specific intercepted error/theme/foundation cases. The existing guarded HTTP harness remains under `backend/tests/`, requires explicit opt-in/loopback disposable database and is never imported by runtime. No shared Auth Redis or real student data was accessed.

Live Holon owner/catalog registration and onboarding remain disabled/unverified, with no public internal paths. The existing Compose/OpenShift contributions remain unapplied; no platform repository, production routing/secret/database or Worker changed. Provisional name confirmation, image/arbitrary-UID/edge qualification, real central cookie/logout/Redis failure checks and separately authorized owner registration remain integration gates.

Current intentional limits are explicit: structured/plot/file authoring supports manual policy and metadata only; automatic code publication has no trusted storage/runtime contract; resource URLs are allowlisted references with no uploads/imports; authoring permissions are independent of delivery. No native outcome tables, observation ledger, releases/audiences/accommodations, learner attempts, private artifacts, evaluations/reviews, Judge, grades, projects, analytics, classroom or legacy migration were implemented.

The next work package may attach native outcomes only to course-owned drafts and stable frozen part/criterion keys under a new instruction. It must preserve these publication/permission invariants. This implementation stops after WP03; WP04 is not started.

Framework references checked during implementation: [react-markdown safe rendering](https://github.com/remarkjs/react-markdown), [KaTeX trust/expansion options](https://katex.org/docs/options.html), and [PostgreSQL trigger functions](https://www.postgresql.org/docs/17/plpgsql-trigger.html). These explain library behavior; test counts above come from executed local checks.
