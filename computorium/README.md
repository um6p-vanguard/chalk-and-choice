# Computorium

Independent Django/DRF API, PostgreSQL academic store and Next.js frontend. `Computorium` and its routes are provisional. This source does not import or start the legacy Flask application. WP04 adds optional native learning outcomes, criterion/whole-part associations and authoring coverage to WP03's immutable course-owned compositions. See the [WP04 report](../docs/computational-course-service/wp04/WP04_REPORT.md), [authoring contract](AUTHORING_CONTRACT.md) and [academic API matrix](API_CONTRACT.md). Earlier work-package reports remain historical records.

`service.config.json` owns the default slug and display name. `SERVICE_SLUG` overrides the slug in Django and at frontend build time. A rename requires matching both processes, rebuilding the web image, updating the proposed deployment paths and separately registering the new platform names. Deployment templates intentionally spell out the provisional routes for review.

## Layout and architecture

```mermaid
flowchart LR
  Browser[Browser: central HttpOnly cookie] --> Web[Next.js /computorium]
  Browser --> API[Django /computorium-api/api/v1]
  API --> Redis[Existing Holon Auth Redis: exact session GET]
  API --> DB[Owned PostgreSQL: runtime DML role]
  Auth[Holon Auth: registration pending] -. dedicated provisioning token .-> Internal[Disabled internal owner endpoints]
  Internal --> DB
  Init[One-shot database initializer] --> DB
  Migrate[Separate migration role] --> DB
```

The frontend loads personal context and authorized offerings through cookie-authenticated API requests. A central session identifies a person; an active local membership permits service access. Academic access additionally requires an active enrollment period or an explicit current teaching/course administration grant. `educator` and `service_admin` alone grant no course access. One educator can teach COMP101 section A and learn in COMP201. Central `SuperUser` adds no academic privilege.

`backend/foundation/` contains 40 domain models and 15 migrations. WP04 adds only LearningOutcome and OutcomeMapping. PostgreSQL enforces academic composite scope/history constraints plus authoring parentage, finite scores, exact rubric totals, local mapping context and published graph/tag immutability. Scope precedes search/count/pagination. Django admin remains disabled. Course administrators manage academics; explicit curriculum author/publisher grants separately authorize content. Loss of active staff eligibility revokes teaching, mentor, course-administration and curriculum grants; restoration never revives them.

## Install and prepare a disposable local database

Use Python 3.10+ and Node 22+. The executed host checks used Python 3.10.12, Node 22.22.0 and PostgreSQL 17. Container recipes use Python 3.12 and Node 22; their images have not been built or deployed by WP01.

From the repository root:

```sh
cd computorium
python3 -m venv .venv
.venv/bin/python -m pip install -r backend/requirements.txt
export PATH="$PWD/.venv/bin:$PATH"

# Choose disposable passwords locally; do not use production credentials.
export COMPUTORIUM_TEST_POSTGRES_PASSWORD='<disposable-postgres-password>'
docker compose -p computorium-wp01 -f deploy/compose.postgres.yaml up -d --wait

export SERVICE_DB_NAME=computorium_local
export SERVICE_DB_OWNER=computorium_migrator
export SERVICE_DB_OWNER_PASSWORD='<disposable-migrator-password>'
export SERVICE_DB_APP_USER=computorium_app
export SERVICE_DB_APP_PASSWORD='<disposable-runtime-password>'
PGHOST=127.0.0.1 PGPORT=55439 POSTGRES_USER=postgres \
  POSTGRES_PASSWORD="$COMPUTORIUM_TEST_POSTGRES_PASSWORD" scripts/ensure-database.sh
# Repeating that exact initializer preserves existing roles, passwords and data.
```

The initializer creates only the named database and roles, installs `btree_gist`, revokes public schema creation and grants the API role table DML/sequence access. It never runs at request/startup time. Existing owner mismatch or excess cluster privileges fail. Existing role passwords are not rotated. Use a clean service-specific role; review inherited role memberships and cross-database connection policies before platform adoption. It does not change other databases' ACLs.

Copy `backend/.env.example` to `backend/.env`, replace the secret and both database passwords, and configure the existing authentication Redis address reachable from your backend. Percent-encode special characters in URL passwords. Django does not auto-load dotenv files; export this private file in your shell:

```sh
set -a
. backend/.env
set +a
cd backend
DATABASE_URL="$MIGRATION_DATABASE_URL" python manage.py migrate --noinput
DATABASE_URL="$MIGRATION_DATABASE_URL" python manage.py migrate --noinput
python manage.py check
python manage.py runserver 127.0.0.1:8010
```

The second migration run reports no migrations to apply. Normal `DATABASE_URL` must use the runtime role; only the one-shot migration process receives the migration URL. Administration credentials belong only to initialization. Never place those credentials in a web build or shared frontend environment. A missing database is an error, not an implicit creation request.

## Run the frontend

In a second terminal, from `computorium/frontend`:

```sh
npm ci
cp .env.example .env.local
# Set the public central-login origin used by your local Holon stack.
npm run dev -- --port 3109
```

Open `http://localhost:3109/computorium`. Keep the browser hostname consistent with central login and the API: `localhost` cookies do not authenticate `127.0.0.1`. Direct-port development explicitly allows `http://localhost:3109` in backend CORS/trusted origins and uses the loopback API origin. `AUTH_REDIS_URL=redis://redis:6379/0` is a container-network example; a host process needs an approved existing tunnel/published Auth Redis address. Never point it at task Redis or create a service-owned session store.

For a production build, remove `NEXT_PUBLIC_API_ORIGIN` (same-origin browser calls) and use either an empty same-origin portal origin or the approved public Holon origin:

```sh
NEXT_PUBLIC_API_ORIGIN= NEXT_PUBLIC_PORTAL_ORIGIN= npm run build
npm run start -- --port 3109
```

`start` serves Next's standalone output and copies its static assets into the standalone tree. Docker serves the same output directly. Next build-time environment is embedded in the public bundle; only the documented public origins/slug/name belong there. The UI redirects `401` to central `/login`, without promising a return redirect; `403`, empty assignment and `503` have distinct screens. All pages share pre-paint `holon-theme` (`light`, `dark`, `system`) and respond to OS/cross-tab changes.

There is no fake authentication mode. A disconnected local deployment can show the central-login or unavailable state. Authenticated synthetic UI scenarios run through the test harness below; live membership provisioning remains disabled until the separately reviewed integration in [INTEGRATION.md](INTEGRATION.md).

## Synthetic academics and explicit first-owner bootstrap

On an empty **disposable** `computorium*` database only:

```sh
DJANGO_DEBUG=true ALLOW_SYNTHETIC_DATA=true python manage.py seed_demo --administration
```

The deterministic fixture contains 32 records: COMP101 Fall 2026 A/B, COMP201 Fall 2026, COMP101 Spring 2027 and independent enrollments/grants. IDs 1001–1005 are synthetic central IDs: learner, section-A educator (also COMP201 learner), unassigned educator, other-section learner and explicit COMP101 course administrator. In tests, 1003's session has central `SuperUser` but no academic grants. No fixture creates a session, central account or portal assignment. The seed command refuses nonempty principal data; it does not overwrite history.

`--administration` loads 47 records in one transaction: it additionally assigns synthetic 1005 explicit COMP201 administration, 1006 section-B teaching, 1007 group-A mentoring, two section groups with members, a local cohort and an explicit learner set. Omit that flag for the original 32-record WP01 fixture. Open `/computorium/administration` for the authorized offering selector, section metadata, roster/transfer controls, teaching/mentor grants, group membership, learner sets and audit history. Local cohort controls require service_admin independently of course access. Each change requires a reason/confirmation; writes carry a UUID request ID and updates carry the expected revision. Current roster reads and historical period reads use separate scope rules: moving to B does not expose A's earlier periods to B staff.

For a real first course owner, first link the actual immutable central ID to an active educator/service_admin membership through the reviewed internal provisioning process. Then an explicitly authorized operator runs:

```sh
python manage.py bootstrap_course_admin \
  --auth-user-id '<actual-central-id>' \
  --course-code COMP101 --course-title 'Introduction to Programming' \
  --operator '<operator-identifier>' --reason '<approved-first-owner-reason>' \
  --confirm-service computorium
```

This command requires the existing membership, creates or selects the course, locks its grant scope and appends an operator audit event. Repeating the same grant makes no change. It refuses to bootstrap a different owner when a current owner exists. It neither creates central users nor infers authority from central roles. Subsequent grant workflows are deferred; do not replace this with an unrestricted admin console.

## Verification

Backend tests require an actual PostgreSQL database. The runner creates/migrates a separate `test_<database>` database, so use **only a disposable harness role** with test database creation rights, never the runtime or production URL:

```sh
cd backend
DATABASE_URL='postgresql://postgres:<disposable-password>@127.0.0.1:55439/computorium_harness' \
  python -m pytest -q
```

For the additional real runtime privilege check, set `COMPUTORIUM_RUNTIME_TEST_DATABASE_URL` to the restricted API role on the initialized loopback `computorium_local` database. Without it, that one check is explicitly skipped. No SQLite fallback exists. `config.test_settings` supplies test-only secrets and origins; Redis records are mocked only in tests. Fresh migrations, second-run no-op and migration/model consistency are exercised in the suite.

Browser tests run against a production build, with test-only HTTP response interception and real Chrome:

```sh
cd frontend
NEXT_PUBLIC_API_ORIGIN= NEXT_PUBLIC_PORTAL_ORIGIN= npm run build
CHROME_BIN=/usr/bin/google-chrome npm test
```

Playwright uses loopback port 3109, owns its server and closes it after testing. Its Chrome sandbox flag belongs to this test process only. It does not execute learner code. Tests cover learner/educator/empty/error states, central-login navigation, detail refresh, production asset paths and shared theme behavior. API permission/constraint tests run separately against PostgreSQL; browser fixtures do not prove live SSO.

To run the **real Django/PostgreSQL browser workflows**, initialize a new disposable database such as `computorium_browser_run1` with the same initializer variables above, migrate using the migration URL, then seed once with `--administration` using the runtime URL. Use a fresh database name on each full browser run; tests intentionally retain their changes. Start this test-only server from `computorium/backend`:

```sh
WP02_BROWSER_HARNESS=true \
  DATABASE_URL='postgresql://computorium_app:<disposable-password>@127.0.0.1:55439/computorium_browser_run1' \
  ../.venv/bin/python -m tests.browser_server
```

Then, in the frontend terminal, run `WP02_LIVE_API_TESTS=1 npm test` against the production build. The five WP02 workflow checks forward browser HTTP requests to this loopback Django server; permission, CSRF, serializers, transactions and database constraints are real. Only central session lookup is synthetic, in `backend/tests/browser_server.py`. The server rejects a non-loopback/non-Computorium database URL and requires explicit opt-in; it is not an application authentication mode and never reads shared Redis. Without this opt-in the five workflow checks are explicitly skipped. The other browser checks use test-only response interception. Stop the harness with Ctrl-C; never run it against shared or production data.

The local cohort API has no authoritative institutional source and no synchronization/import protocol. Cohort membership creates no service membership or enrollment. Learner-set selection is manual among authorized active enrollments; it does not auto-enroll a cohort. Assessment definitions now exist, but releases, outcomes, attempts, grades, reviews, private storage and Worker/Judge remain outside this implementation.

## Authoring setup and verification

On an empty disposable academic database, use `seed_demo --authoring` instead of `--administration` to load WP02 academics plus deterministic WP03 recipes. It publishes manual binary-search code, a typed Newton numeric policy, a granular assessment, safe reading and distinct approved COMP101/COMP201 compositions. This creates no central session, release, extra enrollment or evaluation. Repeating the seed refuses existing content; it never resets history. Root and version-scoped child IDs are deterministic; publication runs through the real services/guards.

For an authorized real operator bootstrap, after normal reviewed provisioning has linked an active educator/service_admin:

```sh
python manage.py bootstrap_curriculum --key computing --title 'Computing library' \
  --auth-user-id '<actual-central-id>' --operator '<operator-identifier>' \
  --reason '<approved-first-publisher-reason>' --confirm-service computorium
```

The command creates the initial library/publisher audit, is idempotent for that grant and refuses takeover when other grants exist. It confers no course administration. Later grants use current publisher authorization; course reuse approval requires explicit course administration separately. No real operator grant was executed by WP03.

Open `/computorium/authoring`: select the curriculum and an authorized course context, create/validate question drafts, assemble exact published questions into ordered parts, edit named criteria and totals, preview safe Markdown/math, then publish/clone/edit/retire versions. Existing private marking is fetched only through its explicitly authorized course endpoint. Course owners separately approve reuse and compose exact published versions. Read [AUTHORING_CONTRACT.md](AUTHORING_CONTRACT.md) for all limits, schema decisions, resource allowlist, canonical manifest and public/private projections. Automatic code publication fails explicitly; no code runs here.

For the complete Chrome suite, create a **new** disposable browser database, migrate, seed once with `--outcomes`, and start the existing guarded test-only `tests.browser_server` as above. Its historical opt-in variable remains `WP02_BROWSER_HARNESS=true`. Then run:

```sh
# computorium/frontend; production origins empty
NEXT_PUBLIC_API_ORIGIN= NEXT_PUBLIC_PORTAL_ORIGIN= npm run build
WP02_LIVE_API_TESTS=1 WP03_LIVE_API_TESTS=1 WP04_LIVE_API_TESTS=1 npm test
```

This executes ten real Django/PostgreSQL browser workflows plus seventeen explicit response-intercepted state/theme regressions (27 tests total). Without the relevant opt-ins the real workflows and WP04 states are reported skipped. The full backend suite remains `python -m pytest -q --tb=short` with the disposable harness URL and optional runtime-role URL documented above. It covers raw SQL immutability, concurrency, lock-wait revocation, strict contracts and populated WP01/WP02/WP03 upgrades; central identity is synthetic only in tests. Stop the harness and remove only the disposable container/volume after validation.

## Native learning outcomes

On an empty opted-in disposable database, `seed_demo --outcomes` includes the earlier academic/authoring fixtures and publishes **new** tagged composition v2 examples. Original WP03 publications remain exact. A new assessment v2 retains the same questions and 10-point maximum, adding Newton convergence/tolerance/failure criteria. COMP101 tags all six binary-search/Newton criteria; COMP201 reuses that assessment with different local outcomes, including an explicit whole-part association. No numeric evaluation contract or academic score is changed.

In `/computorium/authoring`, select a course and **Composition for learning outcomes**. Published versions show safe read-only coverage. **Clone to revise outcomes** explicitly copies independent draft local outcomes/associations; the generic version clone remains untagged by default. Drafts support create/edit/order/remove and associating one criterion or whole part to multiple outcomes. Every command uses the parent's revision, current combined grants, a reason and confirmation; destructive edits also require a local confirmation. Publish through the existing composition action.

**Reuse without local outcomes** creates a destination-course draft sharing the content references with no source outcomes/mappings. Course and composition selections survive refresh via scoped URL IDs; browser storage holds only `holon-theme`. Coverage is authored content metadata, with private associations omitted from the read-only preview. It records no student achievement. Schema-1 publication hashes are preserved; tagged new versions use explicit schema 2. PostgreSQL blocks tag backfill/edit/deletion under published or retired parents. See the authoring contract for request schemas, limits and explicit private-key editor scope.

## Assessment delivery

Apply migrations 0010 and 0011 before serving WP05. Run `seed_demo --delivery` on a new opted-in disposable database to load the earlier fixtures and three deterministic releases. COMP101 and COMP201 share assessment v2 through separate tagged compositions and snapshots. COMP101 section B has an additional untagged WP03 release.

Open `/computorium/delivery` with an explicit instructor or course administration grant. Select an offering, bind exact published content, select audience criteria, preview recipients and distribute with a reason. Reopening a release from its URL rechecks current scope. `/computorium/releases` shows the learner's visible assigned releases, including effective deadline and instructions on the detail page. See [DELIVERY_CONTRACT.md](DELIVERY_CONTRACT.md) and the [WP05 report](../docs/computational-course-service/wp05/WP05_REPORT.md).

To run WP05 Chrome cases with the earlier workflows, seed with `--delivery`, start the existing `tests.browser_server` test harness and set `WP02_LIVE_API_TESTS=1 WP03_LIVE_API_TESTS=1 WP04_LIVE_API_TESTS=1 WP05_LIVE_API_TESTS=1` for `npm test`. WP05 closes with local validation. Live Auth, route naming and production onboarding remain separate gates.

Remove only the disposable local database when finished:

```sh
docker compose -p computorium-wp01 -f deploy/compose.postgres.yaml down -v
```

The Compose test volume contains synthetic data only. Do not use that cleanup command for a shared or production Compose project.

## Learner assessment workspace

Apply migrations 0012 and 0013 before using WP06. On an opted-in disposable database, `seed_demo --attempts` loads earlier fixtures and two supported assessments. Select a **Response practice** release in `/computorium/releases` and open its assessment workspace. Start or resume, save supported responses, review and confirm submission. Refresh follows the exact release and attempt in the URL. Artifact types require a qualifying published profile and enabled private storage.

For local Chrome validation, run the 32 earlier workflows on the production build using `--delivery` and `npm test -- --grep-invert 'WP06|WP07'` with the existing WP02–WP05 flags. Then add `seed_attempts` to that disposable database or use a new database seeded with `--attempts`. Run `WP06_LIVE_API_TESTS=1 npm test -- tests/attempts.spec.ts` with the same test harness. See [ATTEMPT_CONTRACT.md](ATTEMPT_CONTRACT.md) and the [WP06 report](../docs/computational-course-service/wp06/WP06_REPORT.md).

## Private artifact workspace

Apply migrations 0014 and 0015. On an isolated disposable database, `seed_demo --artifacts` adds mixed **Artifact practice** releases for COMP101 and COMP201. Start the test harness with `COMPUTORIUM_ARTIFACT_BACKEND=filesystem` and `COMPUTORIUM_ARTIFACT_FS_ROOT` set to a fresh owner-only absolute directory outside the repository. Run `WP07_LIVE_API_TESTS=1 npm test -- tests/artifacts.spec.ts` against the production build. Run earlier browser fixture sets with the artifact backend disabled, matching their historical capability.

In the assessment workspace, upload source, a literal file or a source-bound PNG and then save the artifact response. A staged object does not change the draft revision until binding. The review and submitted history show safe metadata and authenticated downloads. A changed source requires a matching new PNG.

Use `python manage.py reconcile_artifacts` for a read-only inventory. The [artifact contract](ARTIFACT_CONTRACT.md) describes the profile, exact APIs, storage configuration, limits, recovery and reviewed deployment gates. See the [WP07 report](../docs/computational-course-service/wp07/WP07_REPORT.md).

## References

The governing contract is the repository's [Holon policy v2](../HOLON_SERVICE_INTEGRATION_POLICY.md); design scope is [WP00-AM01](../docs/computational-course-service/wp00/WP00_AM01_CHANGELOG.md). Framework behavior was checked against [Django PostgreSQL constraints](https://docs.djangoproject.com/en/5.2/ref/contrib/postgres/constraints/) and [Next.js basePath](https://nextjs.org/docs/app/api-reference/config/next-config-js/basePath).

## WP08 deadline finalization and Worker

Apply foundation migrations 0016 and 0017 with the existing migrator. They preserve the existing manual submit API and historical response digests. With Worker enabled, an expired draft remains readable while awaiting finalization. The shared Worker then asks the owner to freeze the last saved responses. Submitted attempts display **Awaiting evaluation**.

Worker integration starts disabled. An optional owner image target installs the adapter from the same reviewed Holon checkout as the shared Worker. The [integration guide](INTEGRATION.md#wp08-shared-worker) lists activation prerequisites and paths. The [attempt contract](ATTEMPT_CONTRACT.md#deadline-finalization-and-submission-handoff-v1) defines the transition and handoff. See the [WP08 report](../docs/computational-course-service/wp08/WP08_REPORT.md) for validation and recovery commands.

## WP09 native evaluation and review

Apply foundation migrations 0018 and 0019. Use `python manage.py reconcile_evaluations` to preview a bounded page of submitted attempts, then add `--apply` for standalone processing. Authorized educators review results at `/computorium/reviews`. Learners see status and permitted feedback in the existing assessment workspace.

For a disposable demonstration, run `seed_demo --attempts`, `seed_evaluation_demo` and `python -m tests.wp09_fixture comp101`, then reconcile. Supply `--feedback-seconds 8` to the evaluation seeder and submit immediately for a short local embargo. The [evaluation contract](EVALUATION_CONTRACT.md) defines the marking rules. The [WP09 report](../docs/computational-course-service/wp09/WP09_REPORT.md) records tested combinations and rollout gates.
