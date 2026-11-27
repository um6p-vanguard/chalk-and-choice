# WP09 — Deterministic evaluation, granular criteria and manual review

## Delivered

Computorium now evaluates a numbered frozen submission using native published rules and captures one result per expected task part. PostgreSQL protects the originating attempt, exact response link, frozen rubric identity, immutable part results and append-only review history. A regrade appends a generation and keeps every prior result and decision.

- Native v1 scores numeric equality and tolerance, choice selection and explicit deterministic short-answer normalization. Structured answers, student source, files and plots remain available for manual review. The evaluator reads artifact references and digests without opening their bytes.
- A single automatic criterion may receive the published deterministic result. Multiple or mixed criteria stay unscored for review. Absent answers retain a null response ID. Saved blanks retain their assigned response ID. Operational failures keep the immutable submission and publish no academic result.
- Staff review uses the original section and current educator grants. Whole-part overrides and named decisions remain independent. Reviewers can read the authorized prior decisions and generations. Learners receive per-attempt status and the feedback permitted by the captured and current release dates.
- Standalone reconciliation works with asynchronous evaluation disabled. The optional shared task reserves and evaluates work through the existing WP08 schedule, outbox and receipts. The incremental registry patch remains unapplied in the shared checkout.

The [evaluation contract](../../../computorium/EVALUATION_CONTRACT.md) lists marking policies and API schemas. The [preflight](PREFLIGHT.md) records source revisions, baseline provenance and the frozen decisions.

## Changes

| Area | Paths |
| --- | --- |
| Schema | `backend/foundation/evaluation_models.py`, migration `0018_native_evaluation` and PostgreSQL guards in `0019_evaluation_guards`. Foundation has 43 domain models. |
| Owner policy | `backend/foundation/{evaluations,evaluation_rules,submission_handoff,reviews,evaluation_feedback,evaluation_api}.py`. Learner detail and private artifact serving extend their prior entry points. |
| Local processing and fixtures | `backend/foundation/management/commands/{reconcile_evaluations,seed_evaluation_demo}.py`, `backend/tests/{wp09_fixture,wp09_worker_smoke}.py`. |
| Shared Worker | `backend/foundation/{worker_tasks,deadline_operations}.py`, owner settings, [incremental patch](../../../computorium/deploy/holon-worker-wp09.patch) and opt-in Compose settings. |
| Web | `frontend/app/reviews/page.tsx`, `frontend/components/reviews.tsx`, shared navigation/style and learner workspace result status. |
| Verification | `backend/tests/{test_evaluations,test_holon_evaluation,test_settings}.py`, `frontend/tests/evaluations.spec.ts`. |
| Documentation | Evaluation, attempt, authoring and API contracts, README, integration guide, preflight and this report. |

The WP08 patch applies to Holon HEAD `f84d2d5eb2f17d6dc415684301fb4507d3128dd6`. The WP09 patch applies after it. SHA-256 of the incremental patch is `0afd677118f2a4d0135e0e31618c27435ea3e61e24bb9dc11d34043ab8d577e7`. Both Python 3.12 images built locally using the same patched shared registry. The worker performed only fixed owner HTTP dispatch. The owner performed authorized domain evaluation with its restricted PostgreSQL role.

## Executed validation

| Check | Observed result |
| --- | --- |
| Unchanged WP08 backend | **266 passed, 5 skipped in 130.91 s** in the default-off profile. |
| Unchanged WP08 opt-in adapter | **5 passed in 10.59 s** with the prior registry and disposable PostgreSQL. |
| Unchanged WP08 frontend | Production Next build passed. **42 Chrome cases** passed across delivery, attempt, artifact and deadline fixtures. |
| WP09 owner and prior regressions | **283 passed, 7 skipped in 156.35 s**, including **17 WP09 native and review cases**. The final 17-case native/review file also passed in 15.76 s after tightening the mentor enrollment guard. |
| Final WP08 adapter regression | **5 passed in 11.23 s** with the paired registry and WP09 dispatch disabled. |
| WP09 incremental adapter | **2 passed in 5.58 s** with the paired registry. PostgreSQL discarded evaluation and outbox rows on rollback. Changed payloads and stale leases produced no additional parts, generations or review decisions. |
| WP09 actual Worker and dedicated task Redis | Stopping Redis left a committed queued evaluation and unpublished outbox row. Owner readiness stayed green. The shared flusher and fast pool processed it after Redis returned. The retained Beat schedule found a second submission after the Worker restarted. Each completed with one evaluation, three parts and one terminal audit. Both replayed a cached receipt and rejected a changed fingerprint with HTTP 409. Publication to completion was 0.01 s for each fixture. |
| WP09 frontend | Production Next build passed. **42 earlier cases** passed in segments of 32 (52.1 s), 6 (4.6 s), 2 (3.7 s), 1 (1.4 s) and 1 (1.2 s). **3 WP09 Chrome cases passed in 2.6 s**. The new cases exercise reasoned correction, learner feedback following a short captured embargo, regrade and return to earlier immutable review history. |
| Standalone reconciliation | The restricted runtime role discovered two submitted attempts using dry-run, processed them with two one-row apply pages and found an empty queue on the next pass. |
| Migrations and immutable vectors | Fresh foundation 0001–0019, populated WP08→WP09 and repeat migration checks use PostgreSQL. The saved WP08 deadline digest, timestamp and policy snapshot survived. The original six WP03, two WP04 and the WP06/WP07 digest fixtures remain byte-identical. A SHA-256 comparison preserved 165 of 182 starting files exactly. The 17 changed inventory entries are the listed existing WP09 integration paths. |

The disposable harness used PostgreSQL 17.11, separate bootstrap, migration and runtime roles, Django 5.2.19, Celery 5.5.3, `holon-tasks 1.0.0` from the matched source, Debian Redis server 6.2, Node 22.22.0, Next 16.4.6 and Chrome 153.0.8010.52. Chrome used Django/PostgreSQL APIs with the guarded synthetic central session lookup. The private-artifact verification used real filesystem storage. The actual shared Worker ran in isolation with one Beat and its original fast/heavy pools. No live Auth, student data, Redis, object store or shared deployment credentials were used.

Test setup surfaced the distinction between a service administrator and a review educator. The WP09 synthetic fixture explicitly provisions its course administrator as an educator for the browser workflow. The first Chrome run also targeted the select by its label text. The final workflow selects the accessible combobox directly.

## Reproduction

Prepare a fresh disposable PostgreSQL database with `scripts/ensure-database.sh`. Apply migrations with the migrator URL. Provide the existing runtime-role reference URL for the least-privilege assertion.

```sh
# computorium/backend, disposable URLs and synthetic test settings
python manage.py migrate --noinput
python manage.py makemigrations --check --dry-run
python -m pytest -q --tb=short
# Same isolated setup with the matching shared registry and owner tokens
HOLON_WORKER_ENABLED=true python -m pytest -q tests/test_holon_deadline.py --tb=short
HOLON_WORKER_ENABLED=true COMPUTORIUM_EVALUATION_WORKER_ENABLED=true \
  python -m pytest -q tests/test_holon_evaluation.py --tb=short

# Fresh synthetic WP09 owner database, using its runtime role
python manage.py seed_demo --attempts
python manage.py seed_evaluation_demo --feedback-seconds 8
WP09_FIXTURE_EVALUATE=true python -m tests.wp09_fixture comp101
```

For Chrome, run the guarded browser server with the runtime URL and use a production build. Test the historical fixture sets separately as in WP08. Run `WP09_LIVE_API_TESTS=1 npm test -- tests/evaluations.spec.ts` on fresh WP09 work. The last test appends a generation and the first appends decisions. The rehearsal rebound web and API ports only in the temporary checkout so the existing demo stayed available.

For Worker testing, use a separate task Redis and the shared supervisor built from the paired registry. Seed the same synthetic academic data with Worker evaluation enabled and leave `WP09_FIXTURE_EVALUATE` unset. Run `python -m tests.wp09_worker_smoke outage <attempt-id>` while the dedicated task Redis is down. Start it again with one shared Beat. Run `processed` via the same module. Restart the Worker while retaining Beat state and submit the second course fixture. Confirm that job was discovered and processed. A retry beyond the two-minute lease can receive a new task ID while preserving the evaluation generation.

## Review gates

Computorium remains untracked and needs a reviewed Git checkpoint. The shared Holon checkout is unchanged and the Worker activation flag defaults to false. Matched image deployment, Auth onboarding, ingress and network policy confirmation, and production private storage remain operator gates. WP09 creates the native assessment result and review history. Judge execution, gradebook and later analytics remain outside this package.
