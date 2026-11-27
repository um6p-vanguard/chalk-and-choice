# WP07 integration contract and deployment handoff

This remains an unapplied platform plan. The source review identified Holon at `f84d2d5eb2f17d6dc415684301fb4507d3128dd6`, under `/home/jalal/Documents/SASE_INTRA/SASE_INTRA`; WP05 uses the existing platform contract and the current business route prefix. No portal registration, shared Compose edit, ingress application, production database access or Worker change occurred. See [WP04 preflight](../docs/computational-course-service/wp04/PREFLIGHT.md), [report](../docs/computational-course-service/wp04/WP04_REPORT.md), [academic route inventory](API_CONTRACT.md) and [authoring route/grammar contract](AUTHORING_CONTRACT.md).

## Route and credential inventory

All paths below use the provisional configured slug. Django owns its prefix; the router must preserve it without rewrites.

| Method/path | Boundary | Behavior |
| --- | --- | --- |
| GET `/computorium` and `/computorium/offerings/{uuid}` | Public shell; personal data from authenticated API only | Next basePath; assets under `/computorium/_next/` |
| GET `/computorium-api/health` | Minimal public/probe | Process liveness, no dependency/secret details |
| GET `/computorium-api/health/ready` | Minimal public/probe | PostgreSQL `SELECT 1`; not an Auth Redis readiness guarantee |
| GET `/computorium-api/api/v1/context/` | Central cookie plus active local membership | Own ID/name, single role, service slug, masked CSRF token |
| GET `/computorium-api/api/v1/offerings/` | Same identity plus academic scope | Scoped results/count; `q`, `course`, `section`, `page`, `page_size` (25 default, 100 maximum) |
| GET `/computorium-api/api/v1/offerings/{uuid}/` | Same scope | Own visible offering and sections; inaccessible/missing returns same 404 |
| GET `/computorium-api/api/v1/offerings/{uuid}/sections/{uuid}/` | Matching offering/section scope | Own visible section; swapped or foreign IDs return 404 |
| GET `/computorium-api/internal/holon/roles/?service=computorium` | Disabled by default; internal network plus dedicated Bearer token | Catalog of participant, educator, service_admin |
| PUT `/computorium-api/internal/holon/users/{central_id}/?service=computorium` | Same internal boundary | Idempotent principal/membership link; never grants a course |

Business GET endpoints support the normal DRF HEAD/OPTIONS handling. The scoped academic routes in [API_CONTRACT.md](API_CONTRACT.md) retain `/computorium/administration`. WP03 adds `/computorium/authoring` and `/computorium-api/api/v1/authoring/*` for definitions, explicit grants/reuse approvals, previews and publication; [AUTHORING_CONTRACT.md](AUTHORING_CONTRACT.md) lists every path. Private marking is a separately scoped authenticated browser endpoint with no public/learner entitlement. Django admin, local login, password reset, JWT, delivery, execution, worker and export routes remain absent. Internal provisioning routes are absent from the default Django URL table and absent from all public ingress templates. The web server's lack of a path alone does not secure the API: preserve the explicit API route allowlist.

| Credential/configuration | Consumer | Rule |
| --- | --- | --- |
| `session_id` HttpOnly cookie | Browser → API | UUID only; exact Auth Redis key read. Never stored by frontend JavaScript. Bearer tokens do not replace this cookie. |
| `AUTH_REDIS_URL` | Backend runtime only | Existing authentication Redis, bounded pooled GET. No refresh, enumeration or writes; never task Redis. |
| `DATABASE_URL` | Backend runtime | Service database DML role, no schema ownership/DDL/cluster administration |
| `MIGRATION_DATABASE_URL` / deployment migration URL | One-shot migrate process only | Schema owner; explicitly passed as DATABASE_URL for migrations |
| Initializer PostgreSQL administration credentials | One-shot initializer only | Create only reviewed service roles/database/extension; never mount into API/web |
| `DJANGO_SECRET_KEY` | Backend only | External secret, at least 32 characters; not a session identity issuer |
| `HOLON_PROVISIONING_TOKEN` | Auth owner client and enabled API owner boundary | Dedicated internal provisioning token, constant-time comparison; never worker/Judge/browser credentials |
| `computorium_csrf` + context masked token | Browser API writes | Service path `/computorium-api/`; Secure except explicit local DEBUG; exact trusted origin plus CSRF header required |
| `holon-theme` | Browser localStorage | Appearance only; no identity or authority |

Session documents require `id` (positive bigint integer, not boolean), `email`, `username`, `name`, `role` and `is_active: true`. Policy v2 permits User/SuperUser; current source also defines Observer/SuperObserver. Unsupported roles fail with 401 pending a policy decision; none implies local staff access. An expired key, invalid document or invalid cookie gives JSON 401. No active local membership gives 403. Redis failure gives 503. Responses carry UUID `X-Correlation-ID`, safe JSON errors and `no-store`.

Identity reconciliation changes only normalized email/display name, with audit field names and collision protection. It does not auto-create membership. Deactivation/downgrade takes effect through current local membership checks on every request. Loss of staff eligibility atomically revokes academic grants and, in WP03, explicit curriculum author/publisher grants, with audit evidence. Reupgrade/reactivation requires new grants; old rows never revive. Current grant validity, revocation and local effective role remain independent of central SuperUser. Central provisioning never invents curriculum or course approval.

## Internal owner protocol

The current contract comes from `auth/SERVICE_MANAGEMENT.md` and `auth/app/service_management.py`. It is implemented and contract-tested locally, including strict string identity types, positive bigint IDs, scalar roles, literal active boolean, a single exact service selector, normalized-email conflict and both downgrade/reupgrade and disable/enable sequences. Live Auth calls remain unverified.

PUT accepts exactly these fields, with a single role and literal JSON boolean:

```json
{
  "email": "person@example.org",
  "username": "person",
  "first_name": "Given",
  "last_name": "Family",
  "role": "educator",
  "is_active": true
}
```

Success is `{"user_id": 123, "role": "educator", "is_active": true, "created": false}`. The first newly linked principal returns `created: true`. Repeated identical requests keep one membership and do not append redundant membership audit events. A changed role/status replaces that effective membership state and is audited. Case-normalized email collision returns 409; unsupported/extra/stacked role fields return 422; wrong credentials return 403; wrong service slug returns 404. Invalid JSON uses the standard safe 400 envelope.

After separate authorization, review an Auth owner entry equivalent to:

```python
"computorium": ("COMPUTORIUM", "http://computorium-api:8000/computorium-api/internal/holon")
```

The existing owner client then supports `HOLON_COMPUTORIUM_PROVISIONING_URL` and the dedicated shared provisioning token. Also add the reviewed provisional entry to `auth/app/portal.py:service_catalog` with a `/computorium` launch URL and whatever route allowlists the platform currently requires. Neither file has been edited. Do not enable onboarding until owner registration, token separation, DNS/network and the end-to-end create/update/deactivate cycle are verified against the actual environment.

## Local shared Compose contribution

`deploy/compose.holon.yaml` is an unapplied contribution to the current root `docker-compose-local.yml`. It uses existing `postgres`, authentication `redis` and `sase_network`; it adds no Auth/task Redis/Worker copies. `COMPUTORIUM_SOURCE_ROOT` must be an absolute path to this directory. Required environment names are explicit in that file. The initializer runs first, migrations complete next, then the runtime API starts; the web uses public loopback origins only for this local recipe.

Its YAML and Compose structure were checked with a minimal disposable platform stub. It has **not** been merged into or started against the real shared root Compose deployment. Before use, verify the real root's credentials, database endpoint, network aliases, Auth cookie scope and absence of service/port conflicts. Do not print a rendered Compose document containing secrets. Keep provisioning false until internal-only reachability is reviewed.

## Production deployment sequence

`deploy/openshift.yaml.template` provides proposed non-root API/web deployments, ClusterIP services, explicit business/health/frontend Routes and API ingress NetworkPolicy. It uses RuntimeDefault seccomp, dropped capabilities, no privilege escalation, read-only root filesystems, resource limits and bounded probes. It has image-digest placeholders, external runtime Secret references and no internal path Route. It is not a cluster-validated or applied deployment.

1. Confirm the service name, repository/image ownership and current platform revisions. Build/scan both images and replace digest placeholders; validate arbitrary OpenShift UID and read-only filesystem behavior in the target cluster.
2. Run the one-shot initializer with isolated administration credentials; review existing role memberships and the platform-wide cross-database CONNECT policy. The initializer changes no other service's ACLs. Confirm the API role cannot inherit migration/administration rights.
3. Run migrations using only the separate migration credential, before rolling out API pods. Treat errors as failed releases. Supply runtime Secret fields `DATABASE_URL`, `AUTH_REDIS_URL`, `DJANGO_SECRET_KEY`; do not include migration/administration credentials there.
4. Admit only the reviewed prefix routes. Confirm the target router's prefix matching, network namespace/pod labels, probe access and public rejection of all internal paths. The NetworkPolicy allows Auth and ingress at port level, so path protection relies on the explicit router allowlist plus machine authentication. Set TLS/forwarded-header/HSTS policy at the trusted platform edge; do not trust arbitrary forwarded headers by default.
5. Verify real central-cookie login/logout/expiry and Redis failure against the API. Confirm exact production origin configuration, CSRF behavior for any future writes and theme behavior under the actual edge CSP. The frontend currently permits inline Next bootstrap/theme scripts; a stricter platform CSP needs a reviewed nonce strategy.
6. Separately authorize and apply the Auth owner/catalog entry and internal token configuration; enable provisioning only after negative ingress tests. Verify role discovery, initial link, repeated link, downgrade, disable and email conflict through Auth itself.
7. Provision a real educator/service_admin and explicitly run the audited first-course-owner bootstrap. Do not manufacture central IDs, local sessions, course authority or production academic fixtures.

WP02's new migrations must run before API rollout. They retain WP01 IDs/periods and close preexisting ineligible staff grants with audit evidence. Existing conflicting finite staff intervals will fail the new exclusion constraint and require explicit reconciliation; the migration does not delete or silently merge academic history. Fresh and populated-WP01 upgrade behavior were tested locally; real platform data remains untouched.

Local cohorts are explicitly curated records, managed by service_admin without classroom authority. No authoritative institutional cohort source has been approved or queried. No synchronization/import protocol or automatic enrollment exists. Learner-set additions select already active same-offering enrollments through course administration. Cohort directory operations alone never grant service access or academic rights.

Apply migrations 0006/0007 before serving authoring requests. The additive schema retains WP02 academic rows and introduces curriculum-owned source and course-owned compositions. Published roots/children are immutable under the runtime role; controlled publication/retirement require same-transaction audit. The runtime role still receives no schema/cluster administration. The unchanged initializer's migration-role default grants cover the new tables. Fresh/populated-WP02 upgrades and second migration no-op were verified on disposable PostgreSQL 17; this does not qualify a real platform deployment.

The authoring UI renders Markdown with HTML skipped and non-executing code formatting. Math uses trust-disabled, bounded KaTeX; the lockfile forces patched KaTeX for transitive renderers and npm audit reports no vulnerabilities. Private marking and full private hashes never enter ordinary preview payloads or storage. Review the existing edge CSP/TLS/arbitrary-UID/image gates before any deployment; no image or cluster change was made here.

Apply additive migrations 0008/0009 before serving WP04 code. They add only LearningOutcome and OutcomeMapping, the composition manifest-version selector, indexes, composite ownership and PostgreSQL draft/context/publication guards. Existing migrations 0001–0007 and immutable publication data are unchanged. Never backfill published tags; clone and publish a new version. The existing initializer/default grants cover the two tables; runtime DDL remains denied. Local PostgreSQL fresh/populated-WP03 upgrade and deterministic independent seeding are verified in the WP04 report. These tests do not qualify a production migration or current live Auth integration.

Automatic code intent may be drafted, but publication fails until the later trusted private storage/runtime/Judge contract exists. No fake test identifiers, credentials or execution endpoints are introduced. Definition publication has no delivery side effects. Native outcomes and criterion associations remain local authoring metadata. Attempts, observations/mastery, private artifacts, Worker/Judge, external pedagogy and grades remain deferred. Production onboarding, namespacing approval and real central-cookie/session tests remain separately gated.


Apply migrations 0010 and 0011 with the existing migration role before starting WP05. They add the seven offering delivery tables and database guards. The runtime role uses the existing DML default privileges and requires no additional schema or service credentials. The browser uses `/computorium/delivery`, `/computorium/releases` and same-origin endpoints under the existing business namespace. The local migration, grants and synthetic browser evidence are in the [WP05 report](../docs/computational-course-service/wp05/WP05_REPORT.md). Exact APIs are in [DELIVERY_CONTRACT.md](DELIVERY_CONTRACT.md).


Apply migrations 0012 and 0013 with the existing migrator for WP06. The runtime role uses the existing DML privileges. The nested learner workspace and APIs use the current frontend and business prefixes with central-cookie authentication. Submitted attempts provide durable, indexed records for later owner reconciliation. WP06 introduces no internal timeout route, background task or worker credential. Live Auth sessions, routes and onboarding remain separate gates. See [ATTEMPT_CONTRACT.md](ATTEMPT_CONTRACT.md) and the [WP06 report](../docs/computational-course-service/wp06/WP06_REPORT.md).


Apply migrations 0014 and 0015 before enabling private artifact responses. Local acceptance uses an explicitly configured owner-only filesystem directory. Holon MinIO appears in the mounted Compose and OpenShift source. Provisioning a private bucket and prefix, verifying conditional-create behavior, TLS, backup consistency and scanner qualification are separate platform tasks. The S3 adapter was checked at its interface only. It shares no credentials with Auth or Worker. Leave storage disabled until the target backend is reviewed. See [ARTIFACT_CONTRACT.md](ARTIFACT_CONTRACT.md) and the [WP07 report](../docs/computational-course-service/wp07/WP07_REPORT.md).

## WP08 shared Worker

The [review patch](deploy/holon-worker-wp08.patch) targets the inspected Holon root revision. It registers `holon.computorium.finalize_attempt.v1` and `holon.computorium.sweep_expired_attempts.v1` on the shared fast pool's `computorium` queue and adds Computorium to the existing Beat schedule poll and outbox flusher. The Worker sends only job identities and scalar arguments over HTTP. The registry's preparation hook reads private integrity data in the Django owner. The shared Worker image carries the registry and transport.

- Install matching reviewed `holon-tasks[django]` source in the owner. The optional `worker-enabled` image target requires the `holon_shared` build context. Apply foundation, adapter and Beat migrations with the owner migration role.
- Enable `HOLON_WORKER_ENABLED=true` on the owner and set `HOLON_WORKER_TOKEN` to the value assigned to `HOLON_COMPUTORIUM_TOKEN` on Worker and Beat. Configure the worker URL as the fixed internal `http://computorium-api:8000/computorium-api/internal/async/` or its reviewed direct TLS equivalent. Use distinct Worker, provisioning and operational tokens. The operations bearer is optional.
- Use the existing `task-redis` broker/results and separate read-only central Auth Redis credentials in the owner. Worker needs task Redis and the owner URL/token. Deployment must give it no Computorium application mount or database connection.
- Layer [the opt-in Worker overlay](deploy/compose.holon-worker.yaml) on the local Holon root and [owner contribution](deploy/compose.holon.yaml). It closes the direct API/web host ports and uses a loopback gateway for explicit business, health and frontend routes only. Production ingress must apply equivalent path rules. Keep both internal prefixes off ingress. Configure target network policy so the Worker/Beat can reach the owner's internal async paths.
- Keep a single active shared Beat with its persistent state directory. The owner exports one 20-second interval via the adapter. Registration is polled every 30 seconds. Flushing runs every 10 seconds with pending work held in the owner database. The local overlay does not change the production Worker or service catalog.
- Readiness checks PostgreSQL and remains independent of task Redis. Internal `GET /computorium-api/internal/async/metrics/` uses the operations bearer. It reports overdue and deferred drafts, pending submissions, outbox age and retries, last successful sweep age, a queue-delay sample and failed owner receipts. Shared Worker logs and task Redis failure metadata hold transport retry information. Use job UUID for cross-system correlation.

A reviewed Git checkpoint, matching image provenance, real internal TLS or approved network, Auth integration, private storage qualification, and target ingress checks remain operator gates. See the [validation report](../docs/computational-course-service/wp08/WP08_REPORT.md).

## WP09 native evaluation

Synchronous processing is available with both Worker settings disabled. For optional asynchronous processing, apply the [WP08 patch](deploy/holon-worker-wp08.patch) followed by the [incremental WP09 patch](deploy/holon-worker-wp09.patch) to the documented Holon checkpoint in a rollout checkout. Build the owner adapter and shared Worker from that same source, apply the owner migrations, and explicitly enable `COMPUTORIUM_EVALUATION_WORKER_ENABLED=true` with `HOLON_WORKER_ENABLED=true`. The additional task uses the existing `computorium` queue, 20-second sweep, and single shared Beat.

Keep internal async and provisioning off ingress. Staff review uses the current business prefix and central session. Operational recovery uses the owner outbox and expiry of two-minute evaluation leases. To run standalone reconciliation, disable the evaluation Worker setting and allow outstanding leases to expire. Use the evaluation job UUID and owner receipt to investigate an operational delay. See [EVALUATION_CONTRACT.md](EVALUATION_CONTRACT.md) and the [WP09 report](../docs/computational-course-service/wp09/WP09_REPORT.md).
