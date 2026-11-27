# WP00 — Decisions, policy alignment and open risks

**Status:** Proposed design gate · **Owner:** Vanguard Center
**Classification:** Internal · **Date:** 25 November 2026

**WP00-AM01:** LST-inspired native features, no LST integration or compatibility target. This amendment governs forward-looking decisions; [WP00_AM01_CHANGELOG.md](WP00_AM01_CHANGELOG.md) records supersession and preserved corrections.

This package is documentation only. No runtime files, database, migrations, deployments, data extractions or external services were changed. The top-level [ARCHITECTURE.md](../../../ARCHITECTURE.md) is an input, verified against code; [AS_IS_INVENTORY.md](AS_IS_INVENTORY.md) is the detailed evidence ledger.

## 1. Executive decision summary

Proceed with an **independent course-aware academic delivery service**, using Django/DRF, PostgreSQL and a separate Next.js frontend. Course, CourseOffering, Section, institutional Cohort, Enrollment and explicit staff grants are first-class foundations. Reusable immutable teaching content is separate from offering-scoped releases and recipients. Independent attempts preserve submitted work; evaluations, criterion reviews and grade adjustments retain exact versioned provenance. Each principal has one effective local service role plus separately scoped course assignments.

Holon owns authentication and sessions. The service owns its database, bootstrap, migrations and domain tasks. Shared Holon Worker dispatches allowlisted orchestration tasks back to the owner API through durable outbox/receipts. A separately owned reusable Judge runs submitted source in real isolated runtimes. Native outcomes and mappings, when the authoring feature needs them, are two local tables tied to course-owned content compositions; observed performance is initially recomputed from existing evaluations/reviews. No pedagogical integration, compatibility target, inference dependency or mandatory observation ledger is part of the design.

Legacy credentials/routes/schema/session compatibility are excluded. Every data group has a proposed migration/archive treatment in [DATA_DISPOSITION.md](DATA_DISPOSITION.md). No destruction is approved. Steps/Quiz interoperability, misconduct automation and rankings are deferred. Mastery inference and external pedagogical compatibility are out of scope; no future integration WP is reserved.

## 2. Architecture decisions

| ADR | Decision and reason | Consequence / alternative rejected |
| --- | --- | --- |
| 001 — Product scope | Computing coursework, with code, conceptual, numeric/structured and artifact questions. | Avoid a general LMS or code-only judge UI that cannot assess reasoning. |
| 002 — Clean academic model | Stable Course; temporal Offering; Section; independent Cohort; enrollment and grants. | Global Student/User/group/collection assumptions are not ported. Migration requires explicit attribution. |
| 003 — Identity | Immutable positive central Auth ID; cookie-only validation; no local passwords/participant JWTs. | Local service membership plus resource grants required; central SuperUser confers no course privilege by itself. |
| 004 — Publication versus delivery | Immutable native content/version graphs, separate release/audience/accommodation state. CourseContentVersion belongs to a catalog course; shared question/assessment versions remain reusable. | Cross-course reuse requires a destination composition with its own explicit outcomes/mappings. Existing attempt context cannot be changed by author edits. |
| 005 — Academic history | Numbered immutable submissions, append-only evaluations/criterion reviews/adjustments; grade and outcome-performance views are recalculable. | No destructive reset, same-row exam attempt reuse or title-based grade identity. No extra observation table without demonstrated need. |
| 006 — Storage | Owned PostgreSQL database/role, composite scope FKs, typed relational authorization; selective validated JSONB. Private artifacts with digests/manifests. | A UUID or database name alone does not isolate data; storage and transaction recovery are explicit. |
| 007 — Execution | Shared reusable Judge outside web and Worker; browser runs are untrusted practice. | Neither restricted builtins nor a plain child process is an isolation boundary. Judge infrastructure is a separate WP. |
| 008 — Async integration | Reviewed shared holon-tasks adapter, durable owner outbox/receipts, allowlisted task names, separate task Redis. | No dedicated per-service Celery/Beat and no copying ORM code/DB credentials into Worker. |
| 009 — Independent pedagogy (supersedes original ADR 009) | Borrow instructional ideas only. Native LearningOutcome and OutcomeMapping support later authoring/reporting; no external objects, IDs, feeds, adapters, compatibility tests or future integration WP. | WP01 contains no outcome tables/placeholders. A new product-owner commission would be required to change this non-integration decision. |
| 010 — Observed performance | Derive scoped criterion results from immutable responses/evaluations/reviews and the attempt's pinned local mappings, with explicit selection/as-of policies. | No mastery probability, latent knowledge state, inferred closure or automatic grade-based unlocking. Existing native project/task prerequisites provide progression. |
| 011 — Namespaces/theme | Propose `/computorium` frontend and `/computorium-api/api/v1` business API; internal/admin/assets separate. Follow `holon-theme`. | Codename and routes remain **unregistered proposals**; slug/prefixes must be approved before registration/code wiring. |
| 012 — Legacy disposition | Preserve academic records; import only attributed/reconciled data, archive unsupported/ambiguous records. | No automatic deletion, volume reset or invented historical versions/course assignments. |
| 013 — One effective service role | ServiceMembership is unique by principal, with one validated role/status updated atomically through the dedicated provisioning boundary. Course grants remain separate. | No multi-role join/array, historical role union or central SuperUser promotion. Preserve the unrelated WP00A correction specified in AM01 even though no separate WP00A file is present here. |

## 3. Policy v2.0 compliance design matrix

The policy at the repository root identifies itself as **v2.0, updated 23 October 2026, proposed integration standard**. The user explicitly requires it here, so its requirements govern this design. “Designed” below is not runtime certification.

| Policy area | Proposed compliance / acceptance evidence | Inspection status |
| --- | --- | --- |
| §§1–2 ownership/routes | Register owner, frontend `/computorium`, API `/computorium-api/api/v1`, admin `/computorium-api/admin`, docs/health and static paths; application mounts prefixes; ingress preserves paths. | Prefixes proposed. Older mounted routes use `/api`, `/auth`, `/ws` and root frontend; these are legacy evidence, not a v2 template. |
| §3.1 Auth | Shared DRF cookie-only UUID/Redis record validation; strict central User/SuperUser record; 401/503; no TTL refresh or session enumeration. | Auth producer/session shape verified in older code; local scaffold provides a useful strict adapter but must reconcile v2 roles/access. |
| §3.2 local roles | Principal + one active effective ServiceMembership role + explicit course grants; no inherited academic privileges. Useful denied/no-course states. | Proposed schema/matrix. No local password login or participant JWT; active membership checked per access. |
| §3.3 provisioning | Shared `HOLON_PROVISIONING_TOKEN`, Bearer authorization, constant-time comparison, exact service ID, live role catalog and idempotent single-role account linking. Auth owner/catalog registration required. | Policy verified; current implementation not mounted. Reject invalid/multiple roles before writing; distinguish worker/provisioning/browser credentials. |
| §3.4 admin/CSRF | Holon SSO every admin request, explicit local staff, admin-scoped unique cookie; separate service CSRF cookie and exact origins. Business API never accepts local admin session. No v1 impersonation. | Current v2 admin implementation needs inspection. Planned tests include central logout with residual admin cookie. |
| §3.5 theme | Root Next theme provider uses `holon-theme`, light/dark/system, pre-paint bootstrap, cross-tab/OS updates and storage fallback. | Policy contract; no frontend built in WP00. |
| §§4–5 async | Register fixed versioned owner tasks; shared adapter outbox in owner transaction; owner receipts, non-atomic recovery, one Beat, queue consumers, task Redis separate from Auth. | Policy and its exact adapter reference paths verified; `holon-worker/` absent from mounted checkout. Proposed task schemas are not actual package fields. |
| §5 email | If later enabled, owner selects recipients/renders content; worker applies shared layout/SMTP and delivery receipts. No owner SMTP connection. | Deferred feature, designed boundary; no messages sent. |
| §6 data/API | Service-owned `computorium_db` and least-privileged role proposed; explicit bootstrap/migrations; typed input, scoped bounded collections, safe errors, idempotent writes, private uploads. | Logical design only; schema/bootstrap code not created. Database name follows service ownership convention, subject to approval. |
| §6 local delivery | Root Compose contribution for initializer/migration/API/frontend, existing network/Auth/PostgreSQL/Redis/task Redis and shared Worker registration; no duplicate workers. | No Compose changes. Exact current root file/health dependencies to inspect before integration. Owner must start and retain outbox without Worker being available. |
| §§6,9 ingress/pods | Public resource-prefix allowlist, never broad backend route exposing internal paths; network policy; OpenShift non-root/arbitrary UID, no escalation, dropped capabilities, quotas/probes/shutdown and rollback image. | No deployed state checked. Actual platform registry and manifests remain a review gate. |
| §§7,10 observability/tests | Safe owner/job/task/outcome/latency logs; outbox age, Judge lag, pool capacity, auth errors; no credentials, full task arguments or hidden tests in logs. | Planned scenario suite and future CI gates. No production telemetry read. |

### Proposed registered surfaces and identities

| Surface | Proposed path / setting | Constraint |
| --- | --- | --- |
| Frontend | `/computorium/*` | Next basePath compiled once; assets/native redirects tested. |
| Public business API | `/computorium-api/api/v1/*` | Protected by default; approved resource groups explicitly routed. |
| Admin / docs / health | `/computorium-api/admin/*`, `/computorium-api/docs`, `/computorium-api/health` | Distinct approved routes; docs protected/disabled as appropriate; health minimal. |
| Internal provisioning | `/computorium-api/internal/holon/roles/`, `/users/<auth_id>/` | Off public ingress; exact `service=computorium`; trailing-slash policy matches v2. |
| Internal async | `/computorium-api/internal/async/*` | Reviewed shared adapter paths, per-owner token and allowlist; exact fields taken from package later. |
| Judge ingestion | `/computorium-api/internal/judge/*` | Provisional owner API contract, not Worker/provisioning auth; fixed network-only endpoint. |
| API storage | `computorium_db`, role `computorium` | Bootstrap admin credentials confined to initializer; cross-database access denied. |
| Auth / task connections | `AUTH_REDIS_URL`; `CELERY_BROKER_URL` and result backend | Distinct infrastructure instances per v2. No secret-bearing strings in frontend. |

No WebSocket requirement in v1; scoped polling is sufficient. If later needed, reserve `/computorium-api/ws/*` with per-resource authorization and session revalidation. These names do not reserve or register anything. Rename coherently before the approved slug/prefix freeze.

## 4. Unresolved decisions and recommended defaults

| Decision / owner | Recommended default | Gate affected |
| --- | --- | --- |
| Final service name, slug, owned prefixes, repo/image location — platform + Vanguard | Computorium / `computorium`; dedicated new service source root; paths above. Confirm before route registration or prefix-bearing builds. | **WP01 start** for actual integration scaffold. No namespace has been claimed. |
| Current v2 Holon source/adapter revision and owner registration APIs — platform | Supply current checkout/package; use reviewed adapter rather than reimplementing outbox/receipts. | WP01 Auth/provisioning design reconciliation; async WP before tasks enabled. |
| Advertised single service-role catalog / initial course owner bootstrap — platform + academic owner | Exactly one of participant, educator, service_admin per principal; explicit course grants separate from that selection; approved initial CourseAdministration. | **WP01 start** for permission/role migration choices; no stacked roles. |
| Active membership revocation synchronization — Auth + service owner | Provisioning deactivation updates local membership; API validates live local membership and current central session every access. Require explicit management retry/reconciliation. | WP01 correctness; define behavior when Auth assignment and local grant diverge. |
| Enrollment/section roster source and academic calendar — course owners | Explicit controlled offering enrollment import, with central-ID lookup and audited section periods. No name-based auto-enrollment. | Roster administration WP; synthetic fixtures unblock WP01. |
| Audience updates / section transfer history — academic owner | Frozen recipient snapshots; explicit additions; historical section visibility; no implicit past-data access on transfer. | Release WP; adopt unless owner changes before publication contract. |
| Course grading policy — academic owner | Release pins highest/latest/first/manual, default explicitly selected on publish; no surprise global averaging. | Assessment-release WP. |
| Native outcome authoring/report UX — course/product owners | Optional local tagging in later authoring WP; explicit all-attempt vs grade-selected report; separate criteria, unscored unknowns, no aggregate-score redistribution. | Later authoring/analytics feature choice; **no WP01 blocker**. |
| Judge owner, isolation technology, trust protocol, quotas — infrastructure/security | Separate reusable platform Judge WP with pinned runtimes, signed bound receipts and no egress. | Authoritative code evaluation, **not** WP01 or conceptual/manual assessment. |
| Academic/telemetry/artifact retention and archive access — Vanguard/course/data owner | No destructive action; preserve archive; minimal new telemetry and no automatic deletion until policy approved. | Data cutover/retention execution, not synthetic build. |
| Production ingress/secret/database-role procedures — platform | Explicit public route allowlist; dedicated DB role; three credential classes; reviewed manifests and separate migration Job. | Local/prod integration gates, no deployment in WP00. |

Policy v2 itself is no longer missing: the user supplied it at the root during this audit. What remains unavailable is the implementation revision it references. Older checkout behavior must not override supplied v2 requirements.

## 5. Highest architectural risks

| Priority | Risk | Mitigation / stop condition |
| --- | --- | --- |
| P0 | Cross-offering/section exposure through nested IDs, list counts, exports or artifact links | Composite scope FKs, scoped query services, current grant checks, deny-by-default serializers and adversarial two-course fixtures before delivery features. |
| P0 | Submitted code executed in web/shared Worker environment | No backend legacy runner port. Block authoritative code grading until isolated Judge infrastructure passes resource/trust tests. |
| P0 | Forged or misbound results, changed tests after submit | Immutable digests, numbered evaluation generations, verified bound receipts, separate machine credentials and idempotent criterion-result/grade application. |
| P0 | Lost/rewritten academic history during redesign | Immutable attempts, explicit void/correction trail, archival crosswalks, full row/file reconciliation and rehearsal before cutover. |
| P1 | Central service role becomes accidental course instructor/admin | Separate ServiceMembership/CourseAdministration/TeachingAssignment; no role inheritance or automatic Django superuser mapping. |
| P1 | Stale policy examples substituted for actual adapter/provisioning code | Current package/source inspection gate, contract tests, version-pinned worker/owner images. |
| P1 | Async replay/timeout duplicates evaluations/grades | Durable owner intent, stable job IDs/digests, shared and Judge receipts, locked idempotent application and non-atomic recovery. Outcome views derive from retained results. |
| P1 | Reusing questions silently transfers course outcomes or merges results | Course-owned content compositions, same-context OutcomeMapping constraints, immutable attempt context and scoped reports before aggregation. |
| P1 | Artifacts become public or lose historical references | Private object ownership, safe content projection, immutable hashes, staged states, consistency manifest and bounded URLs/proxy. |
| P2 | Pedagogical overengineering delays basic course delivery | WP01 has no outcome tables. Later add only the two justified native tables; derive reports first; require measured need before materialization or concept relations. No dormant compatibility abstractions. |
| P2 | Uncontrolled domain scope delays basic course delivery | Ship small vertical WPs; defer generic surveys/blog/rankings/telemetry and additional runtimes. |

## 6. Gate outcome

**WP01 may proceed on the independent Computorium architecture**, subject to its existing naming/repository/prefix, single-role/permission/bootstrap and current Holon Auth/provisioning contract gates. The owner may explicitly permit a narrowly scoped contract-driven foundation when current platform source is unavailable; that does not claim live integration. WP01 is identities, roles, courses, offerings, sections, enrollments and a thin Next shell, not native outcome analytics. Actual shared-worker and isolated Judge contracts gate their respective later WPs. No pedagogical repository, publisher, adapter or compatibility fixture is a blocker or planned dependency. Retention and production cutover decisions remain separate. This amendment stops at documentation and does not start WP01.

## 7. WP00 validation record

The original WP00 validation record covered its nine documents, 28-model/107-route inventory and 30 scenario specifications. That record predates this amendment. Current AM01 commands/results, protected-source comparisons, revised scenario count and snapshot-based Git diffstat are recorded in [WP00_AM01_CHANGELOG.md](WP00_AM01_CHANGELOG.md); the validation record is not reused as proof that revised files were checked.

These checks do not execute the application, the proposed scenario suite, migrations, Compose or Judge integrations. No production behavior, data totals, sandbox effectiveness or deployment readiness is claimed.
