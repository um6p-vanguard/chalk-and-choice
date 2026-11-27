# Native evaluation and manual review v1

WP09 evaluates immutable submitted attempts inside Computorium. SubmissionProcessing v1 supplies the attempt ID, offering, pinned release revision and content versions, digest version and exact response digest. The initial evaluation UUID is the WP08 handoff identity. A regrade appends a new generation with the same frozen academic inputs and an explicit parent. The stored input digest binds the evaluation rule version, response digest and exact attempt, release, assessment and composition identities and publication hashes. The assessment publication pins the question and rubric inputs. WP09 uses no executable test suite.

## Native marking

| Published policy | Effective v1 behavior |
| --- | --- |
| Numeric exact or decimal | Compare finite decimal values for equality. The declared units apply as written. |
| Numeric tolerance | Compare `abs(actual - expected) <= atol + rtol * abs(expected)` with exact decimal operations. |
| MCQ and multi-select all-or-nothing | Validate the published selection bounds and stable IDs. The selected set must equal the correct set. |
| Multi-select proportional without penalty | Award selected correct IDs divided by the number of correct IDs. The original minimum/maximum selection and ID rules still apply. |
| Short answer | Use manual review unless the published rule explicitly declares exact comparison or trim plus Unicode case folding. |
| Structured, source code, files and plots | Authorized manual review. Source remains inert text. A supported retained file or plot is served through verified private retrieval. |

A single automatic criterion covering the full part may use the deterministic answer policy. Multiple criteria or a mixed rubric have no accepted v1 allocation, so they enter manual review. Outcome associations have no effect on points. Awarded points use four decimal places and half-up rounding at the criterion. API scores are decimal strings. An absent answer has outcome `unanswered` and a null response ID. A saved blank has outcome `blank` and a real response ID. These outcomes receive zero only under the single-criterion automatic rule. Invalid data is unscored. Manual criteria that have no decision also remain unscored. An operational failure stores a bounded diagnostic code, with no academic part results.

## Staff API

All routes use `/computorium-api/api/v1/reviews/`, the central session, and current academic review authority. Writes require the normal CSRF token and trusted origin. State-changing requests carry a UUID `request_id`, with optimistic revision or generation checks.

| Method and suffix | Contract |
| --- | --- |
| GET `?state=pending\|all&offering=<uuid>&section=<uuid>&group=<uuid>&search=<title>&page=1` | Scope before filtering, count and pagination. Pending is the default. All includes current completed and pending parts. |
| GET `parts/<part-id>/?before=<revision>&as_of=<revision>&marking=1` | Frozen prompt, saved answer, retained object metadata, pinned version and digest, original/effective score and decision history. The optional marking projection requires explicit marking authority. `next_before` paginates authorized history. `as_of` derives the result at the selected review revision. Generation entries link to their counterpart parts when available. |
| POST `parts/<part-id>/` | `{request_id, expected_revision, criterion_key, action, reason, score?}`. Null or absent criterion means the whole part. |
| GET `parts/<part-id>/artifacts/<artifact-id>/download/?preview=1` | Verify the exact retained object on the chosen part. Recheck staff scope after verification. PNG may be inline. Other bytes use attachment disposition. |
| POST `evaluations/<evaluation-id>/regrade/` | `{request_id, expected_generation, reason}`. Current finished generation and marking grant required. The result identifies a new generation. |

A current educator must have an instructor or grader assignment covering the captured section, a course administration grant, or a current `can_review` mentor grant with roster membership spanning the attempt start and still active in an active enrollment. These rules exclude the learner's own submitted work. Course/section transfers preserve the original review scope. A mentor can review their group but cannot request private marking or act on private criteria. History exposes reasons to marking readers and the original reviewer. Foreign records return 404. Role or privileged projection denial returns 403. Invalid input returns 422. Changed requests or stale revisions return 409. Transient owner failure returns 503.

Acceptance awards the exact maximum for the selected scope. Rejection awards zero. An adjustment requires explicit finite score within the frozen maximum. Voiding marks the scope unscored. Corrections append a decision and supersede only the previous decision in that same scope. A whole-part override governs the aggregate and leaves every named criterion's independently derived state intact. Historic generations and review decisions remain readable in scope. A new generation has its own criterion results and decisions.

## Learner projection

The existing attempt detail returns one of `not_started`, `needs_review`, `operational_failure`, or `complete` for submitted work. It emits `evaluation_feedback` only when both the captured and current feedback date are present and reached. `public` feedback may appear at that point. `after_review` requires all effective parts to be scored. `private` question/criterion feedback is withheld. The part score and overall total are withheld whenever their display would expose hidden contributions. The projection carries the evaluated attempt's current generation and visible scores. It omits private expected answers, marking contracts, diagnostics and review reasons.

## Processing and recovery

The standalone `reconcile_evaluations` command is dry-run by default. `--apply` processes one bounded UUID-ordered page, and `--after` advances the cursor. Restart traversal to include concurrent commits sorting earlier than a saved cursor. The owner validates the exact frozen input digest and submitted response manifest before scoring. `EvaluationPart` binds to the exact expected task and its saved response, if present. Deferred database constraints require a complete immutable result set and an audit receipt.

When the optional Worker flag is enabled, the existing WP08 sweep reserves up to eight evaluations per pass and writes them and their outbox intents in the same transaction. The only additional operation is `holon.computorium.evaluate_submission.v1`, using the existing fast queue and shared Beat. The job carries offering, attempt and evaluation IDs, response and input digests and its lease. The owner checks those fields. A lease expires after two minutes, allowing rediscovery of failed or lost jobs. The adapter preserves exact replay and rejects a changed fingerprint for the same job ID. The Worker receives no answer, private marking policy, artifact URL or database credential.
