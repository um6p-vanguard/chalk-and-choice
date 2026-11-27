# WP00 — Assessment grammar and reusable Judge boundary

**Status:** Proposed v1 contracts; Judge infrastructure is a separate later WP
**Classification:** Internal – Vanguard Center · **Date:** 25 November 2026

**WP00-AM01:** LST-inspired native features, no LST integration or compatibility target. Judge evaluation is independent of outcome tagging/reporting.

Legacy evidence: [app.py](../../../app.py), `_grade_exam_submission`, `_run_code_tests_backend`, `_split_visible_hidden_results`; [static/exams.js](../../../static/exams.js), `setupExamRunner`; [templates/exams_take.html](../../../templates/exams_take.html). Integration requirements: [policy v2.0](../../../HOLON_SERVICE_INTEGRATION_POLICY.md), sections 3–6 and 8.5. No current Judge deployment or shared-worker runtime was verified. The actual shared registry/adapter must be inspected before implementing its integration.

## 1. Content grammar

AssessmentVersion composes ordered TaskParts; each part pins one QuestionVersion, maximum points, response schema and native rubric. Definitions are published independently of their releases. The release/attempt pins its course-owned CourseContentVersion; optional OutcomeMapping rows belong to that local context and do not change the Judge contract. Reuse across courses shares neither mappings nor delivery state.

| Question kind | Submitted response | Versioned evaluation contract |
| --- | --- | --- |
| `code_script` | UTF-8 source artifact; language/runtime reference | Fixed input streams, exit policy, stdout/stderr limits, comparison mode and per-test weights. |
| `code_function` | Source artifact and approved entry-point specification | Judge-owned harness invokes declared function with typed fixtures; no arbitrary client-selected evaluation expression. |
| `code_class` | Source artifact and declared interface | Deterministic setup and ordered method-operation fixtures; explicit reset/isolation policy between tests. |
| `numeric` | Typed scalar/decimal representation | Exact or abs/relative tolerance; units where specified; explicit nonfinite policy. Can be assessed without arbitrary code execution. |
| `structured` | Validated bounded arrays/matrices/records | Shape, rank, dtype, element/field comparator and order semantics; reject oversized/ragged input unless schema permits it. |
| `plot_artifact` | Source plus PNG/SVG-safe-rendering policy and provenance metadata | Manual rubric by default; optional future deterministic data-level comparison must be explicitly versioned. A plot preview is not evidence of correct reasoning. |
| `file_artifact` | Owned artifact with digest, size and media type | Manual rubric or a fixed allowlisted Judge harness; file is never executed by Django. |
| `short_answer` | Bounded text | Manual rubric or explicit deterministic normalization/accepted answers; no invented automatic semantic score. |
| `mcq` / `multi_select` | Stable choice IDs | Published answer key and exact/explicit partial-credit policy. Learner IDs never reveal answer keys. |

The v1 service targets computing courses but preserves conceptual questions. Instructional resources are not assessments merely because they appear in a project. Language is a registered runtime capability, not a Python assumption in the database. Python is the recommended first runtime; additional languages require a later infrastructure WP and approved runtime/harness images. No additional-language runtime is implemented in WP00.

## 2. Evaluation contract `computorium.evaluation.v1`

Every contract pins: `question_version_id`, `question_digest`, `task_part_id`, `test_suite_version_id/digest` when executable, `rubric_digest`, `evaluator_version`, runtime image digest, response schema, comparator schema, per-test weights, allowed resources/import capabilities, test visibility, feedback policy and output limits. Publish validates maximum-score consistency and all configured parameters.

For finite numerical values, tolerance comparison is:

```text
abs(actual - expected) <= atol + rtol * abs(expected)
```

`atol` and `rtol` are finite nonnegative values pinned per comparator. Defaults must be stated by the authoring UI; recommended initial float policy is `atol=1e-8`, `rtol=1e-6`, subject to the scientific problem. Decimal/exact integer questions may require exact comparison instead. There is no implicit rounding, dtype coercion, scalar broadcasting or unit conversion.

Nonfinite values use tagged JSON values, not invalid JSON numeric tokens: `{"special":"nan"}`, `{"special":"positive_infinity"}`, `{"special":"negative_infinity"}`. Default `nonfinite_policy=reject`; optional explicit policy can allow same-sign infinity and/or paired NaN. No “all NaNs pass” default. Structured responses pin rank/shape and allowed dtype; a shape/dtype error fails the affected test even if values could be coerced. Structured numbers are bounded in element count and serialized byte size.

Script comparison modes are `exact`, `rstrip_lines`, `normalized_whitespace`, or a declared numeric parser/comparator. Each is specified independently; exact does not silently normalize. Function/class expected values use typed data fixtures and a fixed harness, not arbitrary string `eval()` from a browser. Tests pin seeds, locale, timezone, dependency/runtime versions and fixture digests; network access and wall-clock dependencies are disallowed unless a future approved contract explicitly supports them.

Per-test points are nonnegative and sum to the part maximum. Default partial credit is the sum of passed test weights, including private tests. A typed rubric can instead group tests into all-or-nothing criteria; this rule is published and versioned. Operational failures have **no academic score**, while a valid student's runtime/compile/time/memory/output-limit failure is an academic test outcome according to the rubric. Manual decisions append ReviewDecision, with reason and reviewer, and supersede effective scoring without modifying the receipt or original evaluation.

Granular rubric criteria use stable unique keys such as `loop_invariant`, `implementation`, `numerical_tolerance` and `failure_handling`. EvaluationPart.criterion_results records the published key, result, finite earned/maximum values when scored and exact evaluation/test provenance. ReviewDecision may override a named criterion; an aggregate override does not imply that every criterion passed. The owner validates criterion keys, bounds, grouping and partial-credit totals against the frozen rubric before recording them. These native per-criterion results support later scoped observed-performance queries; Judge requests/results require no local outcome or pedagogical mapping identifiers. See [NATIVE_PEDAGOGY.md](NATIVE_PEDAGOGY.md).

## 3. Browser practice versus authoritative evaluation

Browser Pyodide may run public samples and custom inputs without holding hidden suites or Judge credentials. Feedback is explicitly “practice result.” Browser stdout, claimed pass counts, plots and timestamps are untrusted practice-log metadata. They cannot award a grade, establish authoritative criterion performance or mark a private test passed.

Submitting freezes the actual source/response and artifacts. Authoritative evaluation runs against the pinned private suite in the separate Judge. Students receive a public projection containing scores and allowed public-case feedback; hidden cases return safe aggregate outcomes only. Staff with marking access can inspect private diagnostics through their own scoped view. Error pages, bulk exports, logs and signed URLs must use the same separation. Source submitted in a plot/file is data until the isolated Judge explicitly consumes it.

## 4. Shared infrastructure boundary

```mermaid
sequenceDiagram
    participant B as Browser
    participant A as Computorium owner API
    participant D as Owner PostgreSQL
    participant W as Holon Worker
    participant J as Shared isolated Judge
    B->>A: Submit own attempt with idempotency key
    A->>D: Freeze responses; evaluation; JudgeJob; outbox in transaction
    D-->>W: Shared adapter publishes after commit
    W->>A: Allowlisted dispatch_judge.v1 with owner token
    A->>J: Idempotent job request with fixed destination
    J-->>A: Accepted job identity
    A->>D: Persist acceptance and owner execution receipt
    J->>J: Run disposable quota-controlled instance
    J->>A: Authenticated result availability notification
    A->>J: Fetch bound signed receipt/result
    A->>D: Verify; record receipt/criterion results; project grade
    B->>A: Poll scoped evaluation status
```

Holon Worker dispatches registered task names to the owner API and never imports the business function into its runtime. The owner API can validate responses, compare non-executable typed values, orchestrate requests and commit results. **Neither the owner API nor Holon Worker executes submitted student source**, including harnesses or arbitrary file parsers supplied by users. The Judge receives no application database credentials, Auth cookies, provisioning token or worker token. It has its own approved workload authentication and private test access.

Tentative registry entries (not registered or verified):

| Task name | Queue proposal | Owner execution mode and bounded operation |
| --- | --- | --- |
| `holon.computorium.dispatch_judge.v1` | `computorium.default` | Non-atomic: durable state, one bounded idempotent Judge HTTP submission, then record result/receipt. Recovery by job identity. |
| `holon.computorium.reconcile_judge.v1` | `computorium.default` | Non-atomic: bounded status/result retrieval followed by atomic verification/application. |
| `holon.computorium.finalize_attempt.v1` | `computorium.default` | Atomic: recheck captured deadline/current state and freeze saved work once; emit evaluation intent. |
| `holon.computorium.build_export.v1` | `computorium.heavy` | Non-atomic: bounded authorized pages, staged private artifact, checkpoint and final digest. |

Queue names require pool registration in all deployments; their presence here does not enable them. Use the reviewed `holon-tasks[django]` adapter and its migrations for durable outbox, owner task receipts and scheduling. No direct `send_task()`, per-service Celery worker or per-service Beat. Jobs carry IDs and correlation metadata, not destination URLs, import paths or database connections. Task names, handler, queue and atomic mode must match in the shared registry and owner image. Unknown names fail closed. Worker retry behavior follows policy v2: bounded retry for transient network/5xx/423/429, no blind retry of authentication/identity conflicts; one shared Beat and distinct task Redis.

Owner receipt and Judge receipt are different records. The former proves committed execution of an allowlisted owner handler; the latter binds the isolated evaluation result to exact submitted content and tests. At-least-once worker delivery and HTTP acknowledgement loss are expected. Never claim exactly-once external execution or scoring merely from a Celery result.

## 5. Tentative Judge request/result schema

This is a proposed infrastructure contract, requiring Judge-owner approval. It is not the existing Holon Worker wire schema. IDs below are symbolic examples; real IDs are UUIDs. The Judge contract must use a published JSON Schema/OpenAPI definition before implementation.

```json
{
  "schema_version": "holon.judge.job.v1",
  "job_id": "<stable-uuid>",
  "owner": "computorium",
  "correlation_id": "<uuid>",
  "evaluation_part_id": "<uuid>",
  "request_digest": "<sha256-of-canonical-request>",
  "response": {"artifact_id": "<opaque-ref>", "sha256": "<digest>"},
  "question": {"version_id": "<uuid>", "sha256": "<digest>"},
  "test_suite": {"version_id": "<uuid>", "sha256": "<digest>"},
  "runtime": {"language": "python", "image_digest": "sha256:<digest>", "harness_version": "v1"},
  "evaluation_contract_digest": "<digest>",
  "limits": {"cpu_ms": 3000, "wall_ms": 5000, "memory_mb": 256, "pids": 32, "output_bytes": 65536, "artifact_bytes": 3145728},
  "determinism": {"seed": 0, "timezone": "UTC", "network": "none"}
}
```

No learner names, emails or session IDs are needed by the Judge. Source/test references resolve through an allowlisted artifact protocol with short-lived job-scoped capabilities. Message fields cannot select arbitrary URLs or storage keys. The digest excludes its own value and signature, using an agreed canonical serialization. Fix that canonicalization and signature specification in the infrastructure WP; do not implement custom cryptography.

```json
{
  "schema_version": "holon.judge.result.v1",
  "job_id": "<same-uuid>",
  "receipt_id": "<unique-receipt-id>",
  "owner": "computorium",
  "evaluation_part_id": "<same-uuid>",
  "request_digest": "<same-digest>",
  "status": "completed",
  "suite_digest": "<pinned-digest>",
  "runtime_digest": "sha256:<pinned-digest>",
  "evaluator_version": "<reviewed-version>",
  "started_at": "2026-11-25T12:00:00Z",
  "finished_at": "2026-11-25T12:00:01Z",
  "cases": [{"case_id": "<opaque-case-id>", "outcome": "passed", "earned": "1.0000", "maximum": "1.0000"}],
  "result_artifact": {"id": "<opaque-private-ref>", "sha256": "<digest>"},
  "key_id": "<judge-signing-key-id>",
  "signature": "<signature-over-canonical-envelope>"
}
```

Recommended trust default: scoped workload identity/mTLS or approved internal token for transport, plus signed results with a reviewed asymmetric scheme (e.g. Ed25519) and pinned issuer/key registry. Verify signature, owner, job, response/request/suite/runtime digests, evaluation identity, final status, bounds and known schema before accepting. Rotation supports explicit key IDs and a bounded verification overlap; a compromised key triggers incident/re-evaluation policy. Notifications are hints; fetch a result from a fixed configured Judge endpoint and verify it. A duplicate identical verified receipt is a no-op; the same job with a changed digest/receipt produces conflict and quarantine.

Validate the returned case-ID set against the exact pinned suite: no omitted/duplicate/unknown cases, changed weights or silently successful empty result. Aggregate points from the published contract, check finite bounds and expected outcome categories, and verify referenced diagnostic/artifact hashes before application. Record bounded resource-use metadata for operations; never expose private cases through that metadata.

## 6. Isolation, quotas and failure states

Actual isolation belongs to a separately reviewed reusable Judge WP: disposable runtime instance; unprivileged UID; no host filesystem, service secrets, database or network access; read-only image; ephemeral bounded scratch; process/CPU/wall/memory/output/artifact limits; termination of the full process group; trusted fixed harness; private fixtures mounted only for that job; cleanup and resource accounting. Runtime image and harness are immutable/pinned. A plain Python child process or replacing builtins is insufficient. The final isolation technology and OpenShift policy exception, if any, require infrastructure/security review.

The request's example limits are starting recommendations, not measurements: scripts/functions 3 CPU / 5 wall seconds per case, 256 MB memory, 32 processes, 64 KiB combined text output. Scientific workloads may require a separately approved profile, e.g. 1 GiB memory and a longer bound. A client cannot raise limits; course authors choose registered profiles subject to service/owner quotas. Apply per-enrollment, per-offering and global concurrency/budget limits and a fair queue, so one scientific job cannot starve other courses. Limit total suite runtime in addition to per-case time.

| Condition | Durable state and recovery |
| --- | --- |
| Transaction rollback before submission commit | No published job; learner draft remains. |
| Broker/worker unavailable after commit | Outbox remains pending; explicit queued status; shared scheduler republishes. |
| Worker calls owner twice | Same task/job payload returns stored owner receipt or resumes declared non-atomic checkpoint; changed payload conflicts. |
| Judge accepts but HTTP response is lost | Retry with identical job ID/digest or query status; do not allocate another academic attempt or job generation. |
| Judge overloaded/unavailable | `pending_dispatch`/retryable operational failure; bounded backoff and visible delay; never score zero. |
| Student code fails/uses too much resource | Valid academic outcome (`compile_error`, `runtime_error`, `time_limit`, `memory_limit`, `output_limit`) under the published rubric. |
| Judge host crashes or harness fails | `operational_failure`; preserve frozen attempt, request and diagnostics; retry same immutable evaluation inputs. |
| Invalid signature/version/digest or forged result | Quarantine; no grade or authoritative criterion result; alert with safe IDs. |
| Student closes browser, enrollment revoked or deadline passes | Submitted work remains; authorized grading may finish as institutional academic processing. Learner downloads remain revoked; new submissions require current access. |
| Cancellation races with completion | Cancellation is best effort; keep returned receipt, apply grade only under documented evaluation state; audit disposition. |
| Regrade with new tests/runtime or authorized comparator correction | New Evaluation sequence and JudgeJob generation, explicit authorized reason; previous receipt/results retained. Submitted rubric criterion identities and local mapping context stay pinned; an incompatible criterion-schema change is not a silent regrade. |
| Receipt expiry or irrecoverable lost result | Owner academic receipts are retained per academic policy, independently of shared task/result TTL. Explicit reconciliation before replay. |

Staff overrides, appeals and grade recalculation are append-only audited operations. A crash after committing evaluations/grade projections but before acknowledging delivery must return the same result on retry without duplicate EvaluationPart or GradeAdjustment. Later native outcome views recompute from retained criterion/review records without an additional observation write. No production execution, queue migration or sandbox implementation occurs in WP00.
