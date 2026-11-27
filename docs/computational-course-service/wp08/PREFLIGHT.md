# WP08 — Source inspection and deadline policy

## Checkout and baseline

- Computorium workspace `/home/jalal/Documents/chalkndchoice`, HEAD `1c0225f1eb5232d7e325cbdf610bfc0d8b17a6e2`. `computorium/`, `docs/`, `ARCHITECTURE.md` and `HOLON_SERVICE_INTEGRATION_POLICY.md` were untracked. The operator must review and checkpoint the source in Git before onboarding. No files were staged or committed by WP08.
- Holon source `/home/jalal/Documents/SASE_INTRA/SASE_INTRA`, Git root one directory above, HEAD `f84d2d5eb2f17d6dc415684301fb4507d3128dd6`. Pre-existing changes include Auth, back, front, ticketing and support client submodule pointers and untracked `lst/`. The Auth checkout used for coexistence review is `405b2485ab2b532d43c1b8e6ddc2b2bd514c77df`.
- The mounted integration policy is v2.0. The owner started with Django 5.2.19 and Redis client 7.4.1, without the Worker adapter installed. The mounted adapter declares `holon-tasks 1.0.0` and its Django extra. Both patched images must use the same reviewed source, since the existing distribution version alone cannot distinguish the registry additions.
- Reviewed `holon-worker/README.md`, `shared/pyproject.toml`, `shared/holon_tasks/{registry,messages}.py`, `django_app/{producer,outbox,models,views,schedules,settings,locking,urls}.py`, the adapter migration, `worker/{celery_app,client,scheduler}.py`, `supervisor.py`, `healthcheck.py`, image and Compose templates, and `auth/SERVICE_MANAGEMENT.md`. The fixed registry, database-backed adapter and HTTP broker boundary match the policy. The platform currently polls only Steps and Asterion schedules, and has no Computorium route, pool queue, flusher or owner credentials. The adapter attempts immediate post-commit delivery by default. A review patch adds an opt-out for bounded batches so broker waits stay with the shared flusher.
- Reviewed foundation migrations 0001–0015, attempt and response models, access locks, delivery/release and enrollment transitions, audit immutability, private object handling and existing attempt, artifact and delivery contracts. WP07 migration 0015 is the source leaf. The starting source inventory SHA-256 is `c5eefbe15183f431f23e85d010354f891c4ebe268ea798e039b8a19ccc894035`. Baseline tests start from an isolated copy, with a distinct PostgreSQL instance and rebound harness ports. Results are recorded in [WP08_REPORT.md](WP08_REPORT.md).

## Frozen decision table

| Condition at owner transaction | Result |
|---|---|
| Draft strictly before captured deadline | Preserve writable draft under existing controls |
| Draft at or after captured deadline, release scheduled/open/closed, recipient and current entitlement active | Freeze exactly the persisted rows, including any saved blank |
| Release cancelled/archived, recipient revoked, principal or membership inactive, enrollment or current period inactive | Preserve draft with a bounded operational reason and delayed recheck |
| Private object missing, corrupt, unavailable or unsuitable for retention | Preserve draft with a recoverable operational reason, then retry |
| Attempt already submitted | Keep the original terminal outcome |
| Pinned owner, attempt or deadline mismatch, or stale dispatch lease | No academic change |

The terminal state is `submitted`. A nullable `deadline_finalized_at` records actual owner execution time. Learner-only `submitted_at` and `submit_request_id` remain empty for a deadline transition. The original deadline still anchors cooldown. The separate machine audit uses the job UUID as request identity. The schema has no independent void/disqualification state. Existing terminal release and access controls cover the represented cases.

The single owner schedule performs an atomic bounded sweep that reserves drafts and writes jobs to the actual adapter outbox. The reservation expires even if a broker loses an accepted message. Finalization uses a separate atomic task, with object verification before academic row locks and a locked recheck before commit. The submitted row is the durable WP09 handoff. Historic canonical manifests and rows remain intact.

Runtime review confirmed two adapter details during isolated validation. The schedule endpoint depends on the owner explicitly installing `django_celery_beat`. The adapter originally held a PostgreSQL advisory receipt lock through the handler. The patch adds a registry-owned preparation hook so the finalizer verifies private object bytes before obtaining that lock or beginning the academic transaction. Task publication skips Redis result subscription for deadline jobs because the owner's PostgreSQL receipt supplies the durable result.
