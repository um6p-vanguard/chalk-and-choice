# WP00 — Sequenced implementation plan and acceptance scenarios

**Status:** Proposed work packages, amended by WP00-AM01; none implemented here
**Classification:** Internal – Vanguard Center · **Date:** 25 November 2026

**LST-inspired native features, no LST integration or compatibility target.**

Use [DECISIONS_AND_RISKS.md](DECISIONS_AND_RISKS.md) for the executive decisions/policy gates, [TARGET_DOMAIN.md](TARGET_DOMAIN.md) for the schema and [NATIVE_PEDAGOGY.md](NATIVE_PEDAGOGY.md) for the small local feature sequence. [WP00_AM01_CHANGELOG.md](WP00_AM01_CHANGELOG.md) supersedes contradictory earlier pedagogical instructions. Work packages land as independently testable changes; a written contract is not a running integration.

## 1. WP01 start condition and explicit boundary

**WP01 may proceed on the independent Computorium architecture**, subject to the existing naming, permission and actual Holon platform-contract gates: accept Course/Offering/Section/Cohort and scoped enrollment/teaching rules; confirm the service name, new repository/source root and public prefix ownership; approve one effective advertised service role per principal and the initial course-administrator bootstrap. Central SuperUser alone has no course powers.

Reconcile the current v2 Auth/provisioning implementation, or obtain explicit platform authorization for a contract-driven foundation with mocked **Holon identity/provisioning boundaries only**. Do not claim live integration, route ownership or deployment from a mock. Missing current shared-worker source gates its later onboarding; isolated Judge infrastructure gates authoritative code execution. No production data is needed for WP01.

WP01 is a thin Django/DRF/PostgreSQL/Holon/Next.js academic foundation: identities, one effective service role, courses, offerings, sections, enrollments and own-course views. It creates **no learning-outcome or outcome-mapping tables**, observation ledger, compatibility fields, dormant pedagogical endpoints or extra services. There is no external pedagogical repository, publisher contract, adapter, synthetic compatibility fixture or eventual integration gate. No such service is running or mocked. Retention/cutover approval and optional native outcome UX are later decisions.

Recommended default name is Computorium / `computorium`, frontend `/computorium`, business API `/computorium-api/api/v1`. Until approved these are placeholders. The new codebase does not inherit legacy routes/dependencies. This amendment stops at documentation; it does not automatically start WP01.

## 2. Dependency sequence

```mermaid
flowchart LR
    P01["WP01 Academic foundation"] --> P02["WP02 Scoped academic administration"]
    P01 --> P03["WP03 Immutable content and rubrics"]
    P03 --> P04["WP04 Native outcomes and mappings"]
    P02 --> P05["WP05 Releases and accommodations"]
    P03 --> P05
    P05 --> P06["WP06 Drafts and immutable submissions"]
    P01 --> P07["WP07 Private artifacts"]
    P06 --> P08["WP08 Shared-worker integration"]
    P06 --> P09["WP09 Evaluation and criterion review"]
    P07 --> P09
    P08 --> P09
    J["Separate platform Judge infrastructure WP"] --> P10["WP10 Judge adapter"]
    P09 --> P10
    P09 --> P11["WP11 Gradebook"]
    P10 -.-> P11
    P04 --> P12["WP12 Native performance and feedback"]
    P09 --> P12
    P11 --> P12
    P11 --> P13["WP13 Projects and sequencing"]
    P02 --> P14["WP14 Classroom and communication"]
    P05 --> P14
    P13 --> P15["WP15 Migration rehearsal"]
    P15 --> P16["WP16 Platform qualification"]
    P12 -.-> P16
    P14 -.-> P16
    P16 --> P17["WP17 Approved cutover"]
```

Dashed dependencies apply only when that feature ships: code grades require WP10; native reporting and classroom features need qualification only if included in the release. Gradebook/manual/concept/numeric flows do not depend on a Judge deployment. WP04 adds the optional authoring model after WP03, not before WP01; WP05 can release untagged assessments without WP04. Later offering releases select published mappings through their own course composition. The former external-publication adapter work package is removed, not hidden behind a feature flag.

## 3. Work packages

| WP | Small concrete outcome | Dependencies / gates | Acceptance checks |
| --- | --- | --- | --- |
| **WP01 — Academic foundation** | Django/DRF/PostgreSQL and separate Next shell; strict cookie/session adapter; Principal and one ServiceMembership row per principal; Course, Offering, Section, Enrollment/period and minimal assignment ownership; own-course list. No outcome tables. | Start condition above; current Auth/provisioning reconciliation or explicitly limited contract-driven scope. | Fresh/existing test DB migrations; two-course/two-section fixtures; one effective role; own offerings only; other APIs denied until implemented; 401/503; no local login; theme and namespaced production assets. |
| **WP02 — Scoped academic administration** | Roster/section transfers, course/teaching/group/mentor grants; live provisioning role catalog and idempotent single-role linking; institutional Cohort selection into LearnerSet. | WP01 and current Auth owner registration/provisioning contract. | Revocation, no SuperUser inheritance/self-escalation; one atomic role/status update; invalid/multiple roles rejected; email conflict; token boundaries; transfer history. |
| **WP03 — Immutable content and native rubrics** | Curriculum reuse grants, course-owned CourseContentVersion, assessment/question versions, TaskParts and stable granular rubric keys. Publish/clone/retire with local correctness digests. | WP01; content/permission decisions. | Published content immutable; revision conflicts; same question/assessment reused across catalog courses through distinct compositions; native grammar, criteria and private-result separation. |
| **WP04 — Native learning-outcome authoring** | Only LearningOutcome and OutcomeMapping, with course-content ownership and criterion/whole-part tagging. Parent publication freezes both; no separate mapping-version subsystem. | WP03; product choice to ship tagging. | Same-context FK/criterion validation; cross-course clone omits mappings; publish pins exact context; no observation table, external identifiers, feed or ontology. |
| **WP05 — Releases and accommodations** | Offering bindings, explicit audience/recipient snapshots, timing/attempt policy and accommodations; select optional native mappings by immutable course composition. | WP02–03; WP04 only for tagged releases. | Audience/child scope; explicit additions; captured deadlines; binding course matches offering; started attempts cannot be retargeted by later content/mapping edits. |
| **WP06 — Draft/submission vertical slice** | Revisioned server drafts, independently numbered attempts, typed responses, immutable submit and transactional evaluation intent. | WP05; artifact-enabled types use WP07. | Concurrent start/submit idempotency; changed keys conflict; earlier work retained; attempt pins content version; enrollment checked for every protected operation. |
| **WP07 — Private artifacts** | Private source/file/plot/test ownership, hashes, quota/quarantine, safe download and recoverable staging; browser plot/code snapshot matching. | WP01; storage contract/limits. | Cross-course/other-student denial; traversal/size/type bounds; revocation; stale previews; DB/storage failure reconciliation. |
| **WP08 — Shared Holon Worker onboarding** | Reviewed shared adapter and owner/task/queue registration, durable outbox/receipts, timeout scheduling/reconciliation. | WP06 and actual registry/adapter source plus platform owner. | Rollback/broker failure/duplicate job/changed payload; internal-only routes; separate task/Auth Redis; singleton Beat; no owner DB credentials/source in Worker. |
| **WP09 — Evaluations and criterion review** | Deterministic concept/numeric/structured marking, manual rubric feedback, criterion_results and criterion-specific append-only ReviewDecision. | WP06–08; WP07 for artifacts. | Float/nonfinite/shape semantics; private feedback; mentor/section scope; no self-review; no operational-zero grading; aggregate override never invents criterion success. |
| **Separate Judge infrastructure WP** | Reusable isolated job execution, pinned runtimes, signed bound receipts, quotas/fairness and operations. Not implemented in API/Worker. | Platform/security owner and Judge/artifact trust contract. | Host/network/secret isolation; process/resource/output limits; forged/misbound receipts; crash/retry and cleanup; multiple service owners. |
| **WP10 — Judge adapter** | Shared-worker-driven owner orchestration, durable JudgeJob and verified receipt application to native criterion results. Python first. | WP09 plus isolated infrastructure gate/current adapter. | Lost acknowledgements, duplicates, changed digests, unknown signer, infrastructure versus student-code failures; no source execution in web/Worker. |
| **WP11 — Offering gradebook** | Stable grade columns/source identities, selected-attempt policies and audited manual adjustments over immutable evaluations. | WP09; authoritative code grades additionally require WP10. | No title identity/duplicate award; independent courses/sections; effective review and grade policies explicit; regrade preserves prior results. No outcome subsystem prerequisite. |
| **WP12 — Native observed performance and feedback** | Scoped coverage and criterion-performance query views from existing records and pinned local mappings. Optional later deterministic practice UX only after course examples are approved. | WP04, WP09 and WP11; code-derived views require WP10. | All-attempt versus grade-selected policies/as-of reproducibility; mappings never cross course; unassessed not failed; no mastery/grade-based unlock. Justify measured need before any materialization. |
| **WP13 — Projects and progression** | Immutable project/tasks, existing native dependency graphs, concrete same-offering releases, retry/cooldown, explicit instruction acknowledgements and submission snapshots. | WP11; outcome reporting is not a prerequisite. | Cycles/missing releases rejected; exact task attempts pinned; no GET academic mutation; acknowledgement not proof of understanding; no new concept graph. |
| **WP14 — Optional classroom/communication** | Scoped Session/Attendance/Participation, course forms and announcements, only if in first-release scope. Email through shared Worker if enabled. | WP02/05; compatible Worker contract for email. | Section/session membership, own read/response tracking, no global ranking/misconduct automation or historical message replay. |
| **WP15 — Migration rehearsal** | Synthetic first, then authorized sanitized/restored extraction; reviewed identity/offering crosswalks; row/file manifests; read-only archive and repeatable import. | Approved target mappings/retention access; WP13 for imported project data. | All 28 data groups reconciled; unknown course/version/history quarantined; file checksums; rerun idempotency; no credentials or manufactured outcome history. |
| **WP16 — Platform qualification** | Root Compose initializer/migrations/API/frontend and Worker registration; least-privileged roles; approved ingress/internal networking, OpenShift probes/resources/logs/rollback. | Actual platform source/prefixes and chosen candidate features complete; WP15. | Fresh/existing/no-op bootstrap; services coexist; admin SSO/revoke; no secrets/internal DNS in bundles; internal routes inaccessible publicly; scoped E2E/scans. |
| **WP17 — Explicitly approved cutover** | Freeze/final snapshot/delta/reconciliation, pilot route switch and retained historical archive. | Owner go/no-go and WP16 evidence; retention/cutover approval. | Academic/file totals; preserve new writes through rollback; reconcile old jobs/schedulers; no destructive volume/queue/database reset. |

## 4. Concrete acceptance scenarios to implement

These are specifications, **not test results**. Use a learner in COMP101 Fall/2026 section A and COMP201 Fall/2026 section N; COMP101 also has section B and Spring/2027. Add a section-limited instructor, group mentor and unassigned central SuperUser. All fixtures are native course/assessment data; no external pedagogical service is configured or mocked.

| ID | Scenario and setup | Required assertion / main WP |
| --- | --- | --- |
| S01 | One principal enrolls in COMP101 Fall/2026, COMP201 Fall/2026 and a later COMP101 offering. | Three independent enrollment/result contexts; no uniqueness conflict on principal alone; WP01. |
| S02 | L requests COMP201 attempt/grade through COMP101 URL or swapped nested child ID. | 404 existence-concealment for foreign object; no payload; composite scope constraint rejects direct inconsistent insert; WP01/06/11. |
| S03 | Section A instructor searches, counts, paginates or exports section B records. | Authorized queryset first, no B count/data; explicit forbidden scope 403; WP02/11. |
| S04 | The same QuestionVersion/AssessmentVersion is released in COMP101 and COMP201. | Separate course-owned content compositions, explicitly selected native mappings, releases/enrollments/grades; no silent outcome transfer or rubric mutation; WP03/04/05. |
| S05 | Learner Enrollment or teacher/mentor grant revoked while session remains valid. | Next protected read/write/download denied; queued export rechecks before execution/delivery; WP02/07/08. |
| S06 | Central SuperUser with no local academic grant requests review/grades/admin. | No automatic course/grader/staff privilege; 403 or denied admin home response; WP01/02. |
| S07 | Two concurrent start requests use same recipient/idempotency key; later same key with changed intent. | One numbered attempt; identical response on retry; conflicting intent 409; WP06. |
| S08 | Submitted attempt retried twice, then learner makes another legitimate attempt. | First responses/digest immutable; one submit receipt; second attempt separately numbered with intact earlier snapshot; WP06. |
| S09 | Content author publishes new questions/test suite while an old attempt awaits grading. | Old evaluation cites original exact versions/digests; explicit regrade creates new sequence, never overwrites; WP03/10. |
| S10 | Browser posts forged passing samples or plot preview without valid authoritative receipt. | No grade/private-test credit or mastery; logs tagged practice/unverified; WP06/10/11. |
| S11 | Private result mismatch: correct signature but different job/response/suite digest; unknown signer key. | Quarantine, safe diagnostic, no authoritative result/grade; WP10. |
| S12 | Broker outage after submission; transaction rollback before commit. | Committed intent remains pending for retry; rollback produces no outbox publication; WP08. |
| S13 | Judge accepted job but owner HTTP ack lost; duplicate callback; owner crash after grade commit. | Same stable job, one receipt/evaluation/grade effect, recovery returns recorded outcome; WP10/11. |
| S14 | Judge host/harness fails versus submitted code timeout/memory failure. | Operational failure unscored/retryable; valid student resource failure graded only under pinned rubric; WP10. |
| S15 | Newton numeric results include tolerance boundary, zero expected value, NaN/Inf, wrong shape/dtype. | Published exact/atol/rtol/nonfinite semantics enforced; no implicit broadcast/coercion; WP09. |
| S16 | Author changes a local outcome statement/mapping after submission; a later offering adopts the new version. | Old attempt and report keep old content/mapping version; publication rejects in-place edits; current/as-of reports are reproducible; WP04/05/12. |
| S17 | Binary-search implementation/boundary tests pass while loop-invariant reasoning is incorrect or unreviewed. | Separate named criterion results and local outcomes; no unexplained combined mastery score or fabricated reasoning success; WP09/12. |
| S18 | Section transfer/group revocation with historical attempts and attendance. | Old records retain old section snapshot; new grant does not expose unrelated history; attendance validates meeting-time enrollment; WP02/14. |
| S19 | Learner supplies other course's Artifact ID, traversal filename or private-suite reference. | Reject; no path access/private content; request/quota/type bounds; scoped response download; WP07. |
| S20 | Shared-token classes deliberately swapped across browser/provisioning/worker/Judge endpoints. | Every incorrect class rejected; service ID/role allowlist checked; internal paths absent from public ingress; WP02/08/10/16. |
| S21 | Same central ID is re-provisioned, another ID claims existing email, unknown/multiple roles supplied, then role/status changed. | One membership/role; idempotent same request; collision 409; invalid role rejected before write; downgrade/deactivation effective without deleting academic records; WP02. |
| S22 | Local admin cookie remains after central logout; local cookie sent to business API. | Fresh central validation denies both bypasses; cookie names/paths do not collide with another service; WP16. |
| S23 | Next page deep-link/refresh; saved theme opposite OS; another tab changes holon-theme; storage denied. | Namespaced page/assets/API work in production build; pre-paint theme, same-origin sync and system fallback; no session in storage; WP01/16. |
| S24 | Project prerequisite cycle/missing same-offering release; tutorial GET then acknowledgement. | Publish blocked for invalid graph; GET never awards grade/completion; explicit acknowledgement is unscored participation record; WP13. |
| S25 | Historical fixture has overwritten exam attempt, duplicate grade title, missing/orphan file and unknown course. | Preserve actual known rows; do not invent attempts or offering; quarantine totals balance; independent target grade IDs; WP15. |
| S26 | Row/file import run twice, then importer interrupted mid-batch. | Idempotent source keys/manifests, resumable checkpoints, no duplicate grade/evaluation/artifact; original snapshot unchanged; WP15. |
| S27 | Staged artifact saved but DB transaction fails; later prior-attempt attachment replaced. | Recoverable staged orphan, immutable old digest/reference retained, no automatic history deletion; WP07/15. |
| S28 | Shared-worker owner/task version mismatch, unknown task, queue has no consumer or scheduling restarts. | Fail safely without arbitrary handler import; deployment gate catches missing consumer; one Beat/state survives; WP08/16. |
| S29 | Two courses/users request numeric/private diagnostic/export errors and pagination links. | Stable safe JSON errors/correlation IDs, no hidden tests/PII/session/token/internal URL; counts and links remain scoped; WP09/16. |
| S30 | Reviewer changes a historical decision or manual grade after appeal. | Append superseding decision/adjustment; retain original receipt/history; recompute only the correct offering projection; WP11. |
| S31 | A previous educator role is changed to participant, then old sessions/admin cookies and historical grants are reused. | Current single role is checked; no union with historical roles and no automatic grant revival; staff access denied; records retained; WP02/16. |
| S32 | COMP201 clones a COMP101 composition that references the same shared assessment. | Destination composition has no automatically copied outcomes/mappings; explicit local selection required; source remains immutable; WP03/04. |
| S33 | Outcome report/search/count/export uses another offering, section, mentor group or enrollment ID. | Scope before mapping joins/grouping/count/export; feedback dates/private diagnostics enforced; no data or count leakage; WP12. |
| S34 | Newton exercise passes numerical tolerance but fails convergence criterion or zero-derivative handling. | Distinct local criterion/outcome results with exact tolerance/test/review provenance; no aggregate success substituted for failed criterion; WP09/12. |
| S35 | A part-level review changes grade without reviewing its reasoning criterion; one response is still awaiting evaluation. | No invented criterion passes; review scope and unknown/unassessed denominator explicit; current and as-of reports recompute from retained sources; WP09/12. |
| S36 | A mapping references an outcome from another content version or a nonexistent/changed rubric key. | Persistence/publication rejects the mapping; no latest/global fallback; published course/mapping/criterion identity remains pinned; WP04/05. |

## 5. Native feature sequence and validation

WP01 ships only the academic/platform foundation. WP03 supplies immutable native rubrics; WP04 adds the two justified authoring tables; WP09 records per-criterion marking/review; WP12 derives authorized observed-performance views. Targeted practice follows only with a concrete deterministic UX; concept prerequisites and any observation materialization need a separate demonstrated product/performance case. There is no future compatibility WP or reserved pedagogical queue/task.

Future WPs need PostgreSQL constraint/concurrency tests, permission and contract tests and scoped browser E2E checks. Grade/evaluation correctness is independent of optional outcome tagging. No new runtime test suite is executed by this documentation amendment.

AM01 validators check links/fences/examples/ERD references, plan numbering/dependencies, native mapping-field agreement, absence of obsolete active entities/contracts, preservation of the verified 28-model/107-route inventory and all 28 disposition categories, one-effective-role semantics and unchanged runtime/policy/source fingerprints. Exact commands/results and the snapshot-based Git diffstat are in [WP00_AM01_CHANGELOG.md](WP00_AM01_CHANGELOG.md). Mermaid receives structural checks, not renderer/layout validation.

WP01 may proceed subject to section 1's actual naming, permission and Holon platform-contract gates. This amendment performs documentation updates only and stops here.
