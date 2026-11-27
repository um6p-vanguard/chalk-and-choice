# WP00-AM01 — Native pedagogical features

**Project:** Computorium (provisional) · **Owner:** Vanguard Center
**Classification:** Internal · **Date:** 25 November 2026 · **Status:** Proposed native product design

**LST-inspired native features, no LST integration or compatibility target.**

Computorium is an independent teaching and assessment service for programming-intensive courses. Instructors need to explain what an exercise teaches, assess distinct criteria and give useful feedback. These product needs justify a small local outcome model; they do not require a knowledge-space ontology, publication feed, external identifier, compatibility fixture or inference service. No external pedagogical service is run or mocked.

This document replaces the previous external-publication/evidence design. [TARGET_DOMAIN.md](TARGET_DOMAIN.md) specifies the shared types/constraints; [TARGET_ERD.md](TARGET_ERD.md) shows the compact relationships; [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md) places authoring and reporting after the thin WP01 foundation. [WP00_AM01_CHANGELOG.md](WP00_AM01_CHANGELOG.md) records precedence over superseded prompts and preserves the unrelated single-service-role/provisioning correction.

## 1. Selected product capabilities and phases

| Phase | Capability | User-visible result | Minimal implementation decision |
| --- | --- | --- | --- |
| WP01 foundation | Course/Offering/Section/Enrollment and role isolation | The correct learner and teacher see only their courses/sections. | No learning-outcome tables, empty analytics endpoints or dormant compatibility fields. |
| Phase 1 authoring — WP03 | Native versioned rubric criteria | A computing exercise distinguishes reasoning, implementation, numerical accuracy or robustness where the author chooses. | Extend existing TaskPart.rubric with stable criterion keys; pin them through AssessmentVersion. |
| Phase 1 authoring — WP04 | Explicit local outcomes and criterion/whole-part tagging | Instructors can describe learning goals and relate actual assessment criteria to them. | Add only LearningOutcome and OutcomeMapping when this authoring feature ships. |
| Phase 1 delivery/reporting — WP05/09/12 | Scoped coverage and observed performance | Staff see addressed/assessed outcomes; learners see their criterion results and a clearly stated attempt/evaluation selection policy. | Query retained responses, EvaluationPart.criterion_results and ReviewDecision through pinned mappings. No observation table required. |
| Phase 1 progression — WP13 | Exercise/project/task prerequisites | Required exercises must be completed before dependent work is available under the release's stated rule. | Use existing ProjectDependency, ProjectTaskDependency and same-offering release bindings; no concept graph. |
| Phase 2 feedback — optional WP12 follow-up | Targeted practice | “Review empty-input handling, then try this permitted boundary-case exercise” with the failed criterion shown. | Small deterministic, instructor-approved rule tied to a native criterion and an existing authorized exercise/resource; no hidden inference. Ship only with an agreed UX/rule. |
| Deferred, separate product decision | Concept prerequisites or cached observation materialization | Only a demonstrated sequencing or measured reporting need may justify more schema. | No relation/table, endpoint or placeholder now. Record required semantics and cost before proposing one. |

Outcome reporting describes **observed performance**, not mastery. Gradebook points and a local outcome report have different meanings: tagging a criterion to two outcomes does not create additional academic points or two independent successes.

## 2. Minimum native schema

The two new tables below belong to the later assessment-authoring feature, not WP01. UUID primary key and created_at are inherited from the target conventions; actor IDs reference the central-ID-bound local Principal. No separate outcome publication, mapping-version collection, observation ledger or pedagogical integration subsystem is selected.

| Entity / existing extension | Fields and keys | Why it is needed / lifecycle |
| --- | --- | --- |
| Existing CourseContentVersion | Add `course_id -> Course`; retain curriculum, number, draft/published/retired, publication actor/time and manifest_digest. `uq(course_id,curriculum_id,number)`. | A course-owned composition reuses shared authored questions/assessments but owns its outcome choices. Different offerings of that course may bind the same version; different courses create separate compositions. |
| LearningOutcome | `content_version_id:U; code:S(64); statement:text; position:int; authored_by:B`; `uq(content_version_id,code)`; nonblank code/statement, position >0. | Instructor-authored local learning goal. The catalog course comes from its parent. Code gives local continuity across revisions; no automatic equivalence when wording changes. Parent's publication freezes definition/provenance. |
| OutcomeMapping | `content_version_id:U; task_part_id:U; criterion_key:S(128); outcome_id:U; authored_by:B`; `uq(content_version_id,task_part_id,criterion_key,outcome_id)`. | A many-to-many mapping from one evaluated criterion/whole TaskPart to one or more outcomes through separate rows. Outcome and mapping share content version; task's assessment is included in that composition. Parent version is the mapping version. |
| Existing TaskPart.rubric | Typed JSON with `schema_version`, ordered criteria, stable unique `key`, maximum points, comparator/rubric specification and criterion feedback policy. Reserved `__part__` selects a whole-part mapping. | Criterion identity already belongs to the immutable assessment contract. A separate Criterion table is unnecessary for the selected feature. Keys cannot change inside a published AssessmentVersion. |
| Existing EvaluationPart | Add `criterion_results:J`, keyed by the frozen rubric, containing outcome, finite score/max where appropriate, safe feedback and evaluation/test provenance. | Native results already required for granular marking. Operational failures remain unscored; no fabricated observation is needed. |
| Existing ReviewDecision | Add nullable `criterion_key`; preserve append-only decisions, overrides, reason, reviewer and supersession chain. | Review can correct one criterion without inventing success on other criteria. Null is a part-level aggregate decision only. |
| Existing AssessmentAttempt | Add immutable `content_version_id` matching the release binding; retain response, question/test/evaluation identities and effective policy snapshot. | Makes the local mapping context reproducible even if a later offering binds a new composition. No per-attempt copied outcome rows. |

Publication validates that every mapping points to an outcome in that same content version and a TaskPart in one of its ContentAssessment entries. A non-reserved criterion key must exist in that part's published rubric. The reserved whole-part key is valid for part-level reporting but does not invent finer criterion results. Validation and protected FKs/constraint triggers enforce ownership at persistence boundaries; authoring serializers are not the only defense.

The content manifest includes local outcomes/mappings and exact assessment/rubric versions when present. Digests protect local academic correctness and reproducibility; they do not match objects across services. Published definitions and mapping rows reject payload UPDATE/DELETE; retire preserves retained versions. Correcting a mapping creates another course content version for future releases. Regrading existing submitted work changes evaluation provenance, not its pinned mapping context.

## 3. Reuse without cross-course contamination

Curriculum contains reusable QuestionVersion, AssessmentVersion, ProjectVersion and InstructionalResource material. CourseCurriculum explicitly approves reuse for a catalog course. CourseContentVersion is a **course-owned composition** of those shared authored versions, with optional local outcomes/mappings. OfferingContentBinding must match `content_version.course_id == offering.course_id` and cannot be repointed after use.

For example, the same binary-search QuestionVersion Q3 and AssessmentVersion A2 are included in COMP101 content C101-v2 and COMP201 content C201-v5. COMP101 maps the invariant criterion to `LO-SEARCH-REASONING`; COMP201 may map the same criterion to its own `LO-CORRECTNESS-PROOF`, or leave it untagged. Each release selects the appropriate course composition. Each attempt pins that composition, its own enrollment and offering. Nothing infers COMP201's mapping from COMP101's question ID.

Cloning a composition for another course can retain authorized references to shared authored versions, but does **not** copy its outcomes/mappings automatically. Destination authors explicitly select/author local goals before publishing. Multiple offerings of COMP101 can intentionally reuse C101-v2, while retaining isolated grades, attempts, announcements and observed-performance results. Content-authoring permission does not reveal another course's learner work.

## 4. From criterion to observed performance

The trace is entirely local:

```text
AssessmentRelease -> OfferingContentBinding -> CourseContentVersion (catalog course)
AssessmentAttempt -> AttemptResponse -> TaskPart -> published QuestionVersion/rubric
Evaluation -> EvaluationPart.criterion_results -> applicable ReviewDecision chain
OutcomeMapping (same pinned content version + TaskPart + criterion) -> LearningOutcome
```

A report first scopes enrollment/offering/section/group and feedback eligibility, then joins only the attempt's immutable content version. For each response it selects the allowed evaluation sequence and effective review chain, extracts the named criterion, and maps it to outcomes. It must not join “latest outcome mapping for this question” or aggregate all records with the same principal across offerings.

Every report or reproducible export records: offering/section/enrollment scope; included release and content-version IDs; selected attempt policy (`all_submitted`, `latest_submitted`, `highest_published_grade` or an explicit manual selection); evaluation selection (`latest_effective` or a specified as-of timestamp/sequence); review-chain cutoff; reporting-rule version; exclusions; and generation timestamp. For a criterion-level report, ties/selected attempts follow the release policy rather than silently choosing whichever result looks best. Store this metadata with an export artifact if needed; it does not require an observation ledger.

- **Coverage:** distinguish an outcome with an authored mapping from one actually released, answered and evaluated. Unassessed is not failed, and a mapping does not prove instruction occurred.
- **Observed performance:** show measurable statements such as “boundary criterion passed on 2 of 3 submitted attempts in this release.” Preserve numerator/denominator and selected attempt/evaluation policies.
- **Missing data:** not attempted, awaiting review, operational failure, withheld feedback and voided work are distinct states. Exclude or display them under the stated rule; never silently turn them into zero.
- **Overlapping mappings:** one criterion can address several outcomes, but count the unique response/criterion once within each reported group. Do not add its points repeatedly to a grade or combine unrelated criteria into an unexplained score.
- **Mixed content revisions:** report separately by pinned local outcome definition/version. A stable local code alone is insufficient to merge changed meanings across terms. Default reports are offering-scoped.
- **Feedback safety:** learner projections omit private tests and diagnostics and honor the release's feedback date. A count/export cannot reveal another learner, section or course.

An aggregate ReviewDecision with no criterion key does not prove every criterion passed. It may change the effective part grade while finer outcome performance remains the earlier recorded criterion result, marked as such. If the earlier criteria no longer support a meaningful interpretation, show “not determined by aggregate override”; only a criterion-specific review changes that criterion's effective result. Never distribute an aggregate score adjustment across outcomes automatically.

## 5. Regrade, correction and reproducibility

Each regrade appends an Evaluation sequence with exact question/test/runtime/rubric provenance and the unchanged frozen response. Criterion-specific reviews append decisions; old evaluations/decisions remain. A current observed-performance query may therefore change while a report pinned to the previous evaluation/as-of cutoff remains reproducible. An evaluator with changed criterion schema is incompatible with that submitted rubric unless a separate, explicitly authorized academic correction contract is designed; this amendment does not permit silent criterion migration.

Do **not** add an OutcomeObservation table now. Existing immutable inputs and deterministic query rules satisfy the selected feature. A future materialization proposal must demonstrate a measured query-cost or reproducible-report requirement that retained sources cannot meet efficiently, define uniqueness/supersession/rebuild/retention rules, and preserve the same scope/provenance. A cache, if justified, is a rebuildable projection rather than a new source of academic truth. No external receiver, observation export protocol or latent learner state is planned.

## 6. Computing examples

**Binary search, COMP101.** A task's rubric separates `loop_invariant` (concept explanation), `implementation` (correct result) and `boundaries` (empty input, first/last match, absent value and termination). The instructor maps reasoning and implementation criteria to separate local outcomes. A learner can pass implementation tests while an invariant explanation remains incorrect or unreviewed; the report shows that distinction rather than a single mastery score. A part-level grade remains a rubric-weighted academic score, not a psychological estimate.

**Newton method, numerical methods.** Separate rubric criteria cover `convergence_criterion`, `numerical_tolerance` and `failure_handling`. Evaluation pins absolute/relative tolerances, residual/step conditions, maximum iterations, initial values, nonfinite policy, and cases such as small/zero derivative, divergence and stagnation. A plausible root does not establish compliance with the stopping criterion. A plot can support manual feedback without establishing correct convergence. Each local outcome report cites the particular criterion and applicable evaluation/review version.

**Deterministic practice, later UX.** If the latest permitted evaluation fails `failure_handling`, an instructor rule may suggest an already released robustness exercise. The explanation names the failed criterion and selected attempt. The suggested exercise must be currently visible to that enrollment and in the same offering; the rule cannot reveal private tests, bypass prerequisites, grant access or unlock coursework automatically. Resource suggestions alone do not require a general concept graph.

## 7. Boundaries and remaining product choices

Existing project/task dependencies suffice for the planned progression UX. No new concept-prerequisite relation, inferred prerequisite closure, knowledge-state space, automatic grade-based unlock or mastery probability is selected. If an instructor later demonstrates an unmet concept-sequencing use case, propose a native simple relation and its exact release semantics in that feature WP; there is no schema placeholder today.

Remaining choices are local product decisions: which courses want outcome authoring in their first release; default report attempt/evaluation policy; whether aggregate overrides require criterion review before reporting; and whether a concrete targeted-practice UX merits rules. Recommended defaults are optional tagging, explicit all-attempt versus grade-selected views, no reinterpretation of aggregate overrides, and no practice automation until a course owner approves examples. These choices do not block the independent WP01 foundation or require any external pedagogical contract.
