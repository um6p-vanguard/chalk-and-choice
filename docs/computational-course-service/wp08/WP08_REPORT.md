# WP08 — Deadline finalization and submission reconciliation

## Delivered

Computorium now freezes an eligible expired assessment from its last persisted response rows. The terminal attempt records the original captured deadline and the actual deadline-finalization time. The learner submit timestamp stays empty. Missing answers stay absent, saved blanks remain saved, and artifact-backed responses keep the exact verified object and source pins. Learners see a read-only pending or delayed state until the owner commits the finalization. Frozen work displays **Awaiting evaluation**.

The two fixed Holon tasks run through the reviewed owner adapter. The 20-second sweep reserves at most 16 drafts in ascending next-check time and attempt UUID. Reservation and outbox enqueue commit in one transaction. The receipt and finalization commit together. Outbox publication runs through the shared 10-second flush, and the fast pool consumes the `computorium` queue. There is one owner schedule and one shared Beat. The shared Worker carries no Computorium ORM, application path or database configuration.

| Change | Effect |
| --- | --- |
| Foundation 0016 | Adds the machine timestamp, a draft recheck time and bounded issue code, and indexes for due drafts and immutable handoff. The existing human submission constraints retain their original time boundary. |
| Foundation 0017 | Requires current institutional eligibility, a matching digest schema and an immutable machine audit for deadline transitions. A partial unique audit index prevents a second deadline event. |
| Shared task patch and opt-in owner image | Adds two versioned names, the fast queue, owner dispatch, Beat poll, outbox flush and an optional pre-lock verification hook. Installs the existing adapter and Beat migrations in the owner database. |
| SubmissionProcessing v1 | Supplies deterministic IDs, pinned releases/content and digests for all submitted attempts. The read-only operational API requires its own credential. A repeated traversal catches concurrent committed submissions. |
| Browser | Shows expired, pending, delayed and finalized states through the existing workspace and history. The server remains authoritative for writes and evaluation status. |

The [preflight](PREFLIGHT.md) records source revisions and the frozen decision table. The [attempt contract](../../../computorium/ATTEMPT_CONTRACT.md#deadline-finalization-and-submission-handoff-v1) specifies the WP09 read interface. The [integration guide](../../../computorium/INTEGRATION.md#wp08-shared-worker) records route and credential setup. The [unapplied platform patch](../../../computorium/deploy/holon-worker-wp08.patch) has SHA-256 `0e081f67fca4fd2082329876e2c99bbccb860b11894fced8befe4230a6b24ad2` and passes `git apply --check` against Holon HEAD `f84d2d5eb2f17d6dc415684301fb4507d3128dd6`.

## Changed paths

| Scope | Files |
| --- | --- |
| Owner runtime | `config/{settings,urls,celery}.py`, `foundation/{attempt_models,attempts,attempt_api,artifacts,deadlines,deadline_schedule,deadline_operations,worker_tasks}.py` |
| Owner schema | `foundation/migrations/0016_deadline_finalization.py`, `0017_deadline_guards.py`. The shared adapter and Beat apply their own migrations. |
| Validation | `backend/tests/{test_artifacts,test_deadline_finalization,test_holon_deadline,wp08_crash_wsgi,wp08_fixture,wp08_worker_smoke}.py`, `frontend/tests/deadlines.spec.ts` |
| Browser | `frontend/components/assessment-workspace.tsx` |
| Deployment contribution | `backend/{Dockerfile,.env.example,requirements-worker.txt}`, `deploy/{compose.holon-worker.yaml,nginx.worker-local.conf,holon-worker-wp08.patch}` |
| Documentation | Owner README/integration/attempt/artifact contracts, preflight and this report |

The starting manifest covered 163 non-hidden source and documentation files. Its SHA-256 remains in preflight. Of those files, 150 match their exact starting hashes. The remaining 13 are the listed existing files changed for WP08. Foundation 0001–0015, earlier WP reports and all historical golden data match byte-for-byte.

## Validation

| Executed check | Result |
| --- | --- |
| Unchanged WP07 PostgreSQL baseline | **255 passed in 107.42 s**. Runtime-role schema was migrated separately before the successful run. |
| Unchanged WP07 Next and Chrome | Production webpack and TypeScript build passed. **32 + 6 + 2** Chrome cases passed across the delivery, attempts and private artifact fixture sets. |
| WP08 default-off backend | **266 passed in 128.78 s**, including 255 regressions and 11 deadline cases. All five adapter-only cases were skipped in this profile and executed with the feature enabled. |
| WP08 opt-in owner adapter | **5 passed in 10.30 s**. The cases exercise rollback, one outbox row per reservation, receipt replay and fingerprint conflicts, token/registry isolation, handoff cursor semantics, bounded sweep pages and a failed preparation followed by a replay. The successful private byte read observed no PostgreSQL advisory lock and no open atomic block. |
| WP08 migrations | Fresh 0001–0017 and populated 0015→0017 checked on PostgreSQL. Original WP03/WP04 publication vectors and WP06/WP07 submission digests remained exact. The historic upgrade test preserves both schema versions, submit request IDs and timestamps. Django checks no model drift and repeat migration is a no-op. |
| WP08 production Next and Chrome | Production webpack and TypeScript build passed. **32 + 6 + 2** prior cases passed, followed by **2** real WP08 cases across the pending and finalized fixture phases. |
| Actual shared Worker and task Redis | The isolated run stopped dedicated task Redis, committed a reservation, received a bounded publication failure and served an authenticated pending Chrome read. Restoring Redis allowed the shared flusher and fast pool to dispatch. Restarting both owner and Worker with the same Beat state found a second expired draft. Both executions produced one terminal audit and rejected a conflicting replay. |
| Python 3.12 images and isolated Compose | The owner image built its adapter wheel from the same patched source used by the shared Worker image. Compose ran both images against fresh PostgreSQL and task Redis. The Worker joined the task network and had no database credentials or owner source. The gateway served health and passed business authentication to the owner. Both internal prefixes returned HTTP 404. The optional overlay passed Compose model validation and the Nginx config passed its syntax check. |
| Worker child crash | The Compose probe held the first request before contacting the owner, killed the fast-pool child with SIGKILL and observed the shared Worker requeue. In a second run it held the reply after the owner committed and killed the new child. Both committed one terminal audit. The latter retry returned the cached receipt. |
| Owner process crash and lost reply | A separate HTTP test discarded the response. The Gunicorn crash harness killed the owner child after database commit and before the response. PostgreSQL retained both receipts and replays returned the cached result with one audit per attempt. |

PostgreSQL 17.11, Django 5.2.19, DRF 3.16.1, Celery 5.5.3, `holon-tasks 1.0.0` from the patched source, Django Celery Beat 2.9.0, task Redis server 6.2, Node 22.22.0, Next 16.4.6 and Chrome were used. The host validation used the existing Python 3.10 owner environment and a disposable adapter environment. Owner and Worker builds used Python 3.12. The owner retained its pinned Redis client 7.4.1. The shared Worker retained its pinned client 5.2.1. Browser tests used real Django/PostgreSQL and synthetic central identity lookup. Artifact cases used private filesystem storage outside both checkouts. The WP07 and WP08 copies used isolated ports to avoid the existing local demo.

The successful cold/outage recovery measured 95.56 s from the captured deadline to finalization, including the stopped broker and harness interval. The restarted healthy queue measured 17.12 s from deadline to finalization. Both sampled 0.01 s from publication to execution receipt. The configured 20-second sweep and 10-second flush target roughly 30 seconds plus HTTP and queue time after registration in a quiet healthy stack. Allow another 30 seconds on fresh schedule discovery. There is no bounded maximum during an outage, deferred storage recovery or backlog. The discovery cap gives up to 48 reservations per minute before queue and database limits.

## Recovery and security

- Learner and finalizer lock principal, membership, offering, release, recipient, enrollment/current period and then attempt. Artifact retention acquires object rows after the attempt. The sweep uses `SKIP LOCKED` on expired attempts and locks no parent rows. The adapter prepares object integrity before its job advisory lock. Under the final locks, the owner rechecks the pinned identity and current entitlement. Both timeout and learner submit preserve durable answers.
- A failed publish remains pending with shared adapter backoff. A lost accepted message is recoverable when the two-minute draft reservation expires. An older job whose reservation was superseded makes no change. Current access failures preserve draft rows and recheck after 15 minutes. Recoverable artifact failures retry after two minutes. Verify the original private bytes before restoring them.
- Readiness is based on the owner PostgreSQL connection. The internal metrics route reports draft counts, outbox age/retries, recent sweep age, queue-delay sampling and failed receipts. Review the owner receipt and shared transport logs using the job UUID. If rollout needs to pause, disable scheduling and the owner async routes with the feature setting and keep the migrated data. A schema downgrade after machine finalizations cannot represent their submission shape.
- Central session, provisioning, Worker and operations credentials are isolated. Public Nginx and the existing Route template allowlist business resources and health. Internal execute, outbox, schedules, reconciliation and provisioning stay off the public route. The Worker token authorizes only the shared adapter endpoints. Operational reads expose IDs and digests without response contents, private storage identifiers or grading data.

## Reproduction

Prepare separate disposable PostgreSQL admin, migration and runtime roles with `computorium/scripts/ensure-database.sh`. Apply migrations before pointing runtime-role assertions at that database. Preserve the historical browser fixtures and use separate storage-enabled and storage-disabled databases.

```sh
# From computorium/backend with the disposable test-admin DATABASE_URL
python -m pytest -q --tb=short
# With a patched holon-tasks[django] installation and valid opt-in variables
HOLON_WORKER_ENABLED=true python -m pytest -q tests/test_holon_deadline.py --tb=short
# With the Worker-enabled migration-role database URL
python manage.py migrate --noinput
python manage.py makemigrations --check --dry-run
python manage.py check
```

For the Worker smoke, seed a fresh loopback `computorium_wp08_*` database using `seed_demo --attempts` and run `python -m tests.wp08_fixture comp101` to capture an attempt ID. Run the guarded owner HTTP harness with a runtime URL. Set `WP08_SMOKE_OWNER` to the owner test origin and use the owner settings documented in the integration guide. Run `python -m tests.wp08_worker_smoke outage <attempt-id>` with dedicated task Redis stopped. Restore that Redis and start the patched shared supervisor with both pools and one Beat. Run `recovery` via the same module. Restart the owner and supervisor while preserving Beat state, seed `comp201` and run `scheduled` with its ID. Exercise `lost-reply` in a fresh disposable database with the Worker stopped. For the hard owner-process loss, run `WP08_CRASH_HARNESS=true gunicorn tests.wp08_crash_wsgi:application --workers 2 --bind 127.0.0.1:8028` with the same synthetic owner settings, then run `python -m tests.wp08_worker_smoke owner-crash <attempt-id>`. The smoke commands reject live database or owner hostnames.

The isolated Compose crash run used the optional owner image target and the actual patched Worker Dockerfile. It used PostgreSQL 17 and Redis 6.2 with disposable storage, one shared supervisor, and a test HTTP probe before the owner. The probe held the first call before dispatch or after commit while the test sent SIGKILL to the active fast-pool child. The probe let subsequent calls through and checked the cached receipt flag against the expected crash phase. Runtime PostgreSQL confirmed the terminal attempt and one machine audit in each phase. This isolated run exercised the built components. The shared Holon root services, live Auth, MinIO and production ingress remain separate validation environments.

Run the existing Chrome suites against `npm run build` with the same flags and fixture partition as WP07. Exclude `WP08` from the earlier shared invocation. Test `tests/deadlines.spec.ts` with `WP08_BROWSER_STAGE=pending` during the outage and `WP08_BROWSER_STAGE=finalized` after recovery. Point `WP08_BROWSER_API_ORIGIN` to the local harness when it uses a nondefault port.

## Review gates

The original Holon checkout, running local demo and all earlier migrations were preserved. The workspace remains untracked. The operator must review and checkpoint Computorium in Git before onboarding. Matching Worker and owner artifacts, a target ingress and network policy review, real Auth registration, storage qualification and deployment approval remain separate. No production setting or live shared workload was changed. WP09 begins from the versioned handoff and is outside this package.
