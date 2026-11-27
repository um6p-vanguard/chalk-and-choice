# Learner attempt contract v1 with artifact submissions

An attempt belongs to one release recipient and pins the exact released assessment and course composition. The following decisions apply to the learner take API. The existing assigned release catalogue keeps its WP05 visibility rules.

## Eligibility and lifecycle

Apply the first matching entitlement rule, then the applicable lifecycle row. A replay still requires current entitlement and matching request identity.

| Entitlement condition | Take, history and commands |
| --- | --- |
| Missing, invalid or expired Holon session | 401 |
| Session service unavailable | 503 |
| Disabled local principal or service membership | 403 |
| Missing, foreign or revoked recipient, or enrollment without a current active period | 404 |
| Current assignment exists but release is draft, or visibility has not begun and the learner has no attempt | 404 |
| Current active service membership, assignment and enrollment | Apply the lifecycle table. An independently entitled educator follows the same learner rules. |

| State and server UTC window | No prior attempt, or latest is submitted or expired | Existing draft before captured deadline | Submitted or expired attempt detail |
| --- | --- | --- | --- |
| Scheduled or open, at visibility but before opening | Read summary, start blocked | Resume, save and submit using captured policy | Read-only |
| Scheduled or open, opening ≤ now < effective release close | May start if supported and within allowance and cooldown | Resume, save and submit | Read-only |
| Scheduled or open, now ≥ effective release close | Start blocked | Resume, save and submit using captured policy | Read-only |
| Explicitly closed, any time | Start blocked | Resume, save and submit using captured policy | Read-only |
| Cancelled or archived, any time | Start blocked | Read-only draft | Read-only |
| Draft or unassigned | Hidden | Inapplicable | Inapplicable |

Manual closure ends the release window immediately. An eligible learner can finish a started draft by its original captured deadline while a release is explicitly closed. Archiving or cancellation ends draft writes immediately. They preserve existing work and own historical reads through a known release URL. No historical read bypasses current eligibility. Transfers keep the recorded section at start. WP06 exposes learner-owned attempt routes only.

Visibility and opening are inclusive. Closing and the captured deadline are exclusive. The captured deadline is the earlier of the effective absolute close and start plus effective duration, or the close alone if duration is unlimited. Capture WP05 accommodation deltas in effect at start. Later release revisions, visibility changes and accommodations affect future starts only. State still controls explicit closure, cancellation and archiving as above. All started numbers count even when expired or abandoned. There is no void or reset operation. Cooldown for a new start uses the current release interval from the most recent submission, or from its captured deadline if abandoned. Equality at cooldown end permits a new start. An active draft always takes precedence over a new start. Expiry remains a derived state with persisted draft answers.

## Pinned records and revisioning

A start captures the offering, release, recipient, enrollment, section at start, exact assessment and composition IDs, composition manifest version, immutable ReleaseRevision and effective Accommodation. The attempt keeps a typed schema-1 policy snapshot of release status, visibility/open instants, effective absolute close and duration, attempt limit, cooldown, grade policy and feedback time. The server records an immutable start and deadline. Feedback and grade policy are provenance for later work. They have no effect on WP06 output.

The take outline exposes part type and requirements at visibility. It includes question text and choices only during the effective open window or when resuming a writable draft. Owned attempt details retain their public question context.

Each recipient's numbers increase independently. PostgreSQL uniqueness and an exclusion constraint prevent overlapping working intervals. A submitted attempt ends its working interval at submission. An abandoned draft ends its working interval at the captured deadline. Rows remain in history in both cases. Draft saves increment the attempt's revision once and set each changed response's saved revision to that number. A clear removes only the selected draft answer. Submission is a separate revision. Every committed start, save and submission requires its own same-transaction audit receipt. A start command that resumes an active draft can append a replay receipt without changing the attempt revision.

## Response grammar

All request bodies use strict JSON and UTF-8. The body cap is 512 KiB, with nesting depth at most 10. Duplicate keys, unknown write fields, nonfinite values, invalid Unicode and null characters are rejected. A save carries 1–50 distinct parts from the pinned assessment. Each entry has `task_part_id` and exactly one of `value` or literal `clear:true`. A missing entry leaves the saved response unchanged.

| Kind | Version-1 wire value |
| --- | --- |
| Numeric | A string such as `"-12.50"` or `"0"`. Optional leading minus, integer portion without leading zeroes, no exponent or surrounding whitespace, up to 12 fractional digits, absolute value ≤ 1,000,000. Stored as minimal decimal text, including canonical `"0"` for signed zero. Units are supplied in the public question schema and are not included in the value. |
| MCQ and multi-select | Array of unique opaque published IDs within the published min/max. MCQ expects one ID. Stored in ID order. |
| Short answer | UTF-8 text within the published Unicode character limit. Empty and whitespace-only drafts are retained verbatim and distinguishable from an absent row. A required short answer must contain a nonwhitespace character at submission. |
| Structured float64 | JSON numeric values in the exact published rank and shape. Rank 0 is a scalar. Finite IEEE 754 values only. Signed zero becomes positive zero. |
| Structured int64 | Exact JSON integer within JavaScript's safe range, or a quoted signed integer for the full 64-bit range. Stored as a canonical integer string. |
| Structured bool | JSON booleans in the exact published rank and shape. |
| Structured record | Rank-0 object with exactly the published fields. Integer, decimal, boolean and string fields follow the corresponding scalar formats. Array and record fields accept bounded nested finite JSON containers. |
| Code, file or plot | A ready private artifact reference in the required published slots. Unsupported profiles and disabled storage block a new start. See [ARTIFACT_CONTRACT.md](ARTIFACT_CONTRACT.md). |

Structured responses respect the published shape, element count and byte limits on compact UTF-8 JSON, both before and after normalization. Nested record containers stay within the request depth and published byte limits. Required parts must be present and valid before submit. Optional missing parts are omitted. No response is manufactured for a missing part.

## API

Let `R = /computorium-api/api/v1/assigned-releases/{release}/`. IDs are UUIDs. The server resolves the current principal and recipient from the Holon session and published assignment.

| Method and path | Contract |
| --- | --- |
| GET `R/take/` | Safe outline with title, instructions, course, offering timezone, server time, public part data, eligibility/window, close/open, remaining allowance, cooldown end and latest attempt summary |
| POST `R/attempts/start/` | `{request_id}`. Starts a new attempt or returns the live draft. |
| GET `R/attempts/` | Own paginated summaries in descending number order. Uses the service standard 25/100 page bounds. |
| GET `R/attempts/{attempt}/` | Owned attempt receipt, public outline, frozen version references, effective state, write eligibility and answer rows with saved revision and update time |
| PATCH `R/attempts/{attempt}/responses/` | `{request_id,expected_revision,schema_version:1,answers:[...]}`. Saves the entire batch or rolls it back. |
| POST `R/attempts/{attempt}/submit/` | `{request_id,expected_revision}`. Requires complete required answers and freezes the current revision atomically. |

Write receipts include ID, number, stored state, revision, start/deadline, immutable policy snapshot and, when submitted, submission time, response digest and `evaluation_status:"not_started"`. They contain no answer values. An exact UUID and body retry by the same currently entitled learner returns the original receipt even after expiry, closure or cancellation. A changed intent with the same UUID, stale revision, exhausted attempt limit, blocked lifecycle or an unavailable artifact type produces 409. Type errors and incomplete required answers produce 422. Foreign release, attempt and part IDs are concealed with 404. The API inherits CSRF, exact trusted Origin/Referer, no-store headers, correlation IDs and 401/403/503 responses. GET operations perform no attempt or delivery writes.

## Submission digest and future handoff

For typed-only attempts, the canonical schema-1 digest is SHA-256 over compact UTF-8 JSON with sorted object keys, no ASCII escaping and no nonfinite values. The object contains `schema_version`, `attempt_id`, `assessment_version_id`, `content_version_id` and `answers`. Each answer entry contains `task_part_id`, `kind` and canonical `value`, ordered lexicographically by part UUID. Missing responses are omitted. The public receipt digest covers the learner's submitted data and pinned identifiers. The authoritative content manifest digest, private marking definitions, private rubric criteria, evaluator internals and correctness keys are excluded from learner payloads.

When an artifact response is present, digest schema 2 pins the verified artifact descriptors and source association. The submission response reports the frozen digest version. Schema-1 responses preserve the same canonical bytes and history. See [ARTIFACT_CONTRACT.md](ARTIFACT_CONTRACT.md).

The submitted AssessmentAttempt and response rows are a durable unprocessed submission. A future owner reconciliation job can scan `state='submitted'` in `(submitted_at,id)` order using the existing index. It must deduplicate against its future evaluation or outbox receipt and use the exact captured source and response digest. WP06 supplies no queue, evaluation table or timeout writer. Expired drafts remain persisted and read-only until a later reviewed finalization contract. The Next browser stores only appearance preference in persistent storage. Saved answers come from Django.

## Deadline finalization and submission handoff v1

Learner save and submit still require a writable draft before the captured deadline. Human submit retains its completeness check, submit timestamp, request ID and historical receipt. At `server_now >= deadline_at`, an enabled owner exposes `deadline_status: "pending"` on readable expired drafts. A recoverable operational issue uses `"delayed"`. Expired drafts are read-only in both cases. After a deadline transition, the owner exposes `deadline_status: "finalized"` and `deadline_finalized_at` on history/detail. `state` remains `submitted`, `submitted_at` is null and detail reports `evaluation_status: "not_started"`. The captured deadline continues to anchor cooldown.

Scheduled, open and manually closed releases may finalize started work. Cancelled and archived releases, revoked recipients and inactive principal, service membership, enrollment or enrollment period preserve their drafts. The owner applies the current entitlement check and retains the captured content, accommodation, release revision, deadline and section. Every saved row is retained, including a saved blank. Missing questions stay absent. Deadline consumption never starts an attempt. The terminal audit event uses action `attempt.deadline_finalize`, machine actor `holon_worker` and the job UUID. The unique terminal receipt and the immutable submitted row commit together.

### SubmissionProcessing v1

`GET /computorium-api/internal/async/submissions/?after=<attempt-uuid>` is available with Worker enabled and a dedicated `COMPUTORIUM_OPERATIONS_TOKEN`. It exposes at most 50 frozen attempts in ascending UUID order. The response includes `schema_version: 1`, `results` and `next_after` (null on the last page). Each result includes attempt ID and number, offering and release IDs, pinned release revision, assessment/content version IDs, manifest and digest versions, response digest, learner and deadline timestamps, and `state: "awaiting_evaluation"`.

`evaluation_identity` is UUIDv5 in the URL namespace over `urn:computorium:evaluation:v1:<attempt-uuid>`. The cursor is valid for a traversal. Repeat traversals from the beginning and deduplicate by identity to include concurrent commits that sort behind an existing cursor. History, learner submissions during outages and deadline finalizations all use the same query. Later revocation preserves an already submitted attempt. WP09 can use the stable identity as a unique constraint for an actual evaluation. A Holon execution receipt records task execution in the owner database. The handoff contains no evaluation score or Judge receipt.

## WP09 evaluation projection

Submission and deadline receipts keep their original state and digests. Submitted attempt detail uses the current effective native evaluation for its `evaluation_status` and optional `evaluation_feedback`. The individual attempt remains the scope of these results. Historic regrades append generations, and current feedback requires the captured and release dates. The internal WP08 handoff now lists submitted attempts awaiting their initial evaluation. Pending retries remain discoverable in the WP09 owner queue. See [EVALUATION_CONTRACT.md](EVALUATION_CONTRACT.md).
