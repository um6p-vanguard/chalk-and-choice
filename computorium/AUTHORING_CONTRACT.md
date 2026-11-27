# WP04 authoring and publication contract

This is a native definition-authoring surface. Publishing creates immutable content, never a release, enrollment, attempt, code execution or grade. The provisional frontend is `/computorium/authoring`; routes below are relative to `/computorium-api/api/v1/authoring/`. Browser authentication, CSRF, trusted origins, safe JSON/correlation IDs and disabled live onboarding retain the [integration contract](INTEGRATION.md).

## Authority and ownership

| Operation | Required current authority |
| --- | --- |
| List/read public-safe question, assessment and resource previews; create/edit drafts; clone published versions | Active educator/service_admin membership plus explicit author or publisher grant for the curriculum |
| Publish/retire shared source | Explicit curriculum publisher grant plus active staff eligibility |
| Grant/revoke author/publisher | Current curriculum publisher; known eligible target; no self-grant |
| Approve/revoke course reuse | Current curriculum grant plus explicit CourseAdministration for the selected course |
| Read course composition | Current curriculum grant plus explicit teaching/administration in that course |
| Create/edit/clone composition | Current curriculum grant, course administration and active CourseCurriculum approval |
| Publish composition | Curriculum publisher, course administration and active reuse approval |
| Retire preserved composition | Curriculum publisher and current course administration; an old approval may be revoked |
| Read private question/assessment marking | Explicit curriculum grant, current academic staff scope in the named course and its active reuse approval |
| Student/central SuperUser/service_admin without the grants above | No authoring access; no role inheritance |

Curriculum creation/first publisher uses `bootstrap_curriculum`, an explicit audited operator command analogous to first-course-owner bootstrap. There is no broad curriculum-creation browser API or Django admin bypass. Curriculum grants authorize shared source in that library, including drafts; they do not expose another library or any learner records.

Loss of active staff eligibility revokes all active CurriculumAuthorGrant rows in the provisioning transaction, with audit records. Reupgrade/reactivation requires new explicit grants. Grant/reuse records cannot reopen or be deleted. Reuse revocation blocks new work/publication while preserving earlier versions. Source publication and course approval are independent permissions.

The library root serializes version allocation and publication. Commands recheck/lock the actual authorizing grant after acquiring the root, preventing a revocation during a lock wait from authorizing a stale write. Current membership and the course context are also checked under transaction locks.

## Routes

Let `L = curricula/{curriculum_uuid}/` and `C = courses/{course_uuid}/curricula/{curriculum_uuid}/` below this authoring prefix.

| Path | Methods / purpose |
| --- | --- |
| `curricula/` | GET scoped list, q search, counts and pagination; includes own can_publish capability |
| `courses/` | GET own academic course contexts and visible approved curricula; no institutional directory |
| `L/grants/`, `L/grants/{grant}/revoke/` | GET/POST explicit grants; POST revoke with expected revision |
| `C/approvals/`, `C/approvals/{approval}/revoke/` | GET/POST course reuse approvals; POST revoke |
| `L/validate-question/` | POST bounded typed draft validation, no persistence/execution; automatic code publication remains unavailable |
| `L/questions/`, `L/questions/{version}/` | GET list/detail public projection; POST draft; PATCH draft |
| `L/assessments/`, `L/assessments/{version}/` | GET list/detail; POST draft assembly; PATCH complete draft assembly |
| `L/resources/`, `L/resources/{version}/` | GET list/detail; POST/PATCH safe resource draft |
| `C/compositions/`, `C/compositions/{version}/` | GET list/detail; POST/PATCH course-owned composition |
| Each version detail plus `publish/`, `clone/`, `retire/` | POST focused lifecycle action with expected revision |
| `C/questions/{version}/marking/` | GET explicitly authorized private contract/full digest |
| `C/assessments/{version}/marking/` | GET full part rubrics/private question contracts/full digest |

No automatic model serializer, public documentation, arbitrary import, executable test upload, resource-fetch, release or learner-submission endpoint exists. Lists scope before q/status filtering and bounded pagination (25 default, 100 maximum). Foreign/missing parent-child IDs use the same safe 404. A preview is a safe projection, not anonymous access or student entitlement.

All mutations use nonblank `reason`, UUID `request_id`, and positive integer `expected_revision` for updates/actions. Identical current-authorized retries replay one result/audit; changed content with the same ID or a stale revision returns 409. A successful create/action returns `{id,revision,number,status}` for versions. Errors use 401/403/404/409/422/503 and correlation IDs, without private values. JSON input is read with a 64 KiB bound; duplicate keys, excessive depth, malformed Unicode and NaN/Infinity are rejected. Each contract JSON is bounded to 32 KiB, prompts/resources to 16,000 characters, assessments/compositions to 50 members and rubrics to 30 criteria.

## Version-1 question grammar

Every `response_schema`, `public_content` and `marking_contract` has literal integer `schema_version: 1`. Unknown fields/modes are rejected. Public content is `{schema_version,examples}` with up to 20 bounded strings; MCQ kinds additionally require choices `[{id,text}]`. Choice IDs and criterion/part keys are stable lowercase ASCII identifiers, not display positions. No public field carries correct IDs, answers, private harness policy or marking content.

Marking always has `schema_version`, `evaluation` (`manual`/`automatic`) and `feedback` (`public`/`after_review`/`private`). Additional fields are kind-specific:

| Kind | Response and marking contract |
| --- | --- |
| code_script | Declared allowlisted language, standard/scientific capability; io `{entry:stdin,output:text\|json,max_output_bytes:1..65536}`. Manual marking requires `harness_ref:manual-review` and a normalized manual rubric. |
| code_function | Same capability fields; signature `{name,arguments:[{name,type}],result}`. Types: integer/decimal/boolean/string/array/record; maximum 16 named arguments. No evaluation expression. |
| code_class | Same capability fields; class_name, at most 16 declared methods `{name,arguments:[type],result}`, fixture_shape `ordered_method_calls`. No fixture execution. |
| numeric | format exact/decimal, bounded units, nonfinite reject. Automatic policy requires finite signed decimal answer and comparison exact/decimal/tolerance; tolerance requires explicit nonnegative atol and rtol. |
| structured | shape up to rank 4, exact rank, dtype float64/int64/bool/record, comparator exact/tolerance, explicit max_elements (≤10000), max_bytes (≤262144), nonfinite reject. Float tolerance requires atol/rtol; record has bounded named typed fields and rank 0. WP03 accepts manual evaluation only. |
| mcq / multi_select | Integer min/max selection bounds; unique opaque choices. Private correct_ids and explicit all_or_nothing or multi-select proportional_no_penalty policy. No evaluation is performed here. |
| short_answer | max_length 1..16000. Manual policy, or automatic intent with normalization exact/trim_casefold and bounded private answers; no semantic auto-grading. |
| plot_artifact / file_artifact | Bounded safe MIME allowlist and maximum bytes (≤10 MiB), manual policy only. WP07 supports private learner uploads for qualifying profiles. See [ARTIFACT_CONTRACT.md](ARTIFACT_CONTRACT.md). |

Code automatic intent is valid in a draft **without** a fake harness reference. Publication explicitly fails until a future trusted frozen private test/runtime contract exists. The publication contains no placeholder digest, test URL, credential, private test attachment or Judge adapter. Manual code publication requires a rubric whose criteria are all manual and sum to 1.0000; assessment parts reuse its criterion keys with their own point weights.

Points are nonnegative finite decimal **strings** with at most four fractional digits and maximum 1,000,000. Numeric answers/tolerances are decimal strings with at most twelve fractional digits, bounded magnitude; negative tolerances and nonfinite values are invalid. JSON number/string mixtures and exponent notation are rejected. The initial nonfinite policy is explicitly reject. These choices concern authored policies, not learner-response evaluation.

Example numeric question body, plus the common command metadata:

```json
{
  "stable_key": "newton-root",
  "kind": "numeric",
  "prompt": "State the positive root of $x^2-2$.",
  "response_schema": {"schema_version": 1, "format": "decimal", "units": "", "nonfinite": "reject"},
  "public_content": {"schema_version": 1, "examples": []},
  "marking_contract": {"schema_version": 1, "evaluation": "automatic", "feedback": "after_review", "answer": "1.41421356237", "comparison": "tolerance", "atol": "0.0001", "rtol": "0"}
}
```

This private authored answer is never present in the ordinary read projection. The declaration does not calculate a learner's result.

## Rubrics, assemblies and resources

TaskPart input is `{question_version_id,part_key,max_score,required,rubric}`. Array order becomes contiguous positive positions. The exact question must be published in the same curriculum. A rubric is `{schema_version:1,criteria:[...]}`; each criterion has unique stable `key`, `name`, `description`, decimal-string `max_points`, feedback policy and manual/automatic evaluation type. `__part__` represents an explicit whole-part outcome association and is not a criterion key.

Criteria sum exactly to the part maximum; part maxima sum exactly to assessment max_score. PostgreSQL checks finite bounded scores, unique keys/positions, rubric totals and published source parentage; services validate the complete grammar/graph again before publication. Manual questions cannot claim automatic part criteria. Parts of a manual code question use exactly its frozen manual criterion keys.

Assessment creation takes stable_key, title, instructions, max_score and parts. A draft update replaces the ordered part graph atomically with revision protection; clone gives a new assessment version and new version-scoped part identities. Stable part UUIDs derive from version ID and part_key, so draft revisions retain a key's identity without reusing another version's part IDs.

Resource drafts take stable_key/title/kind/body/safe_uri. Body is safe text/Markdown. URLs must be HTTPS on docs.python.org, numpy.org, scipy.org, en.wikipedia.org or ocw.mit.edu, without credentials, nonstandard port or fragment. URLs are references only; the server never fetches them. Uploads/private storage remain deferred.

Composition creation/update takes ordered `assessment_ids` and `resource_ids`, with no duplicates. All referenced versions must be published in the approved curriculum; the destination course owns the composition. Cross-course reuse explicitly selects the same approved shared version IDs into a different destination composition; it never copies learner state. Same-course cloning creates a new numbered draft. No offering binding/release row is created; Fall/Spring can later deliberately bind the same catalog-course composition through the future delivery work.

## Canonical publication and projections

The authoritative `digest` field stores SHA-256 over a documented version-1 manifest: UTF-8 JSON, sorted keys, compact separators, ensure_ascii false, no nonfinite values. Numeric scores serialize to four-place strings. Version IDs, family/root IDs, version numbers and parent IDs are included; mutable availability/revision/timestamps are excluded. Question manifests include the exact response/public/**private marking** contract. Assessment manifests pin definition, instructions, evaluator contract, rubric, ordered parts, exact question UUIDs/digests and point/required settings. Composition manifests pin course/curriculum ownership and ordered assessment/resource UUIDs/digests. Resource manifests freeze title/kind/body/safe URI. CourseContentVersion uses the common `digest` column for its manifest digest rather than a duplicate hash column.

Publication locks/validates the graph and commits status, digest, publisher/time and a reasoned request audit together. PostgreSQL defends published/retired roots and nested part/composition members against ORM/direct SQL update/delete. Child edits lock their parent, so publication cannot race a late nested write. Retirement permits only the audited published→retired availability change, preserving payload/digest. Deferred guards require a matching publication/retirement audit in the same transaction, including savepoints. No academic/delivery operation is part of publication.

Ordinary previews expose only explicit safe fields. They omit marking contracts, private rubric criteria and full private manifest hashes. `public_digest` hashes the safe projection with status/revision/publication time removed; it is clearly a public checksum, not the authoritative private manifest digest. This avoids exposing a small MCQ/numeric answer space through a public private-contract hash. Full question/assessment hashes and marking require the separate course-scoped endpoint. HTML Markdown is skipped, code is formatted without execution and KaTeX uses trust false and bounded expansion. No marking or session credential is stored in browser storage.

The UI has kind-aware code/numeric/MCQ fields, a validated structured editor for the other kinds, exact integer-based point totals, ordered part/criterion editing, clone/edit flows and explicit reason/confirmation. Existing question marking is loaded explicitly under course authorization before draft editing; assessment draft editing loads the full authorized rubric so hidden criteria are not lost.

## Native composition outcomes (WP04)

Only LearningOutcome and OutcomeMapping are added. Every row belongs to one CourseContentVersion. Codes are local to that version/course: matching codes imply no equivalence across courses. The same exact assessment/question may be reused with different local outcomes. Associations neither change rubric weights/contracts nor duplicate score or test success.

Let `V = courses/{course}/curricula/{curriculum}/compositions/{version}/`, relative to the authoring prefix above.

| Path | Methods and specific body fields |
| --- | --- |
| `V/outcomes/` | GET paginated outcomes, optional `q` (≤128 characters); POST `{code,statement,position}` |
| `V/outcomes/{outcome}/` | GET scoped detail; PATCH `{code,statement,position}` (URL binds the outcome; a conflicting body outcome_id is rejected) |
| `V/outcome-remove/` | POST `{outcome_id}`; atomically removes its draft associations and the outcome |
| `V/outcome-order/` | POST `{outcome_ids:[uuid,...]}` containing every local outcome exactly once; positions become 1..N |
| `V/mappings/` | GET paginated visible associations; POST `{outcome_id,task_part_id,criterion_key}` or `{outcome_ids:[uuid,...],task_part_id,criterion_key}` |
| `V/mapping-remove/` | POST `{mapping_id}` |
| `V/coverage/` | GET ordered outcomes with associations, included published parts/criterion choices and unmapped outcomes/visible criteria |

Each mutation additionally requires the common `reason`, `request_id` and **parent composition** `expected_revision`. Success is HTTP 200 `{id,revision,number,status}` for the parent, plus the affected `outcome_id`, `mapping_id` or `mapping_ids` where applicable. The parent revision increments once per command, including batch mapping; the audit targets that composition. A replay still requires current permission. Malformed/unknown fields return safe 422; stale revision, changed request reuse, duplicate identity/position/association or frozen composition return safe 409; foreign scoped targets return 404. CSRF, exact trusted Origin, 64 KiB parsing and shared safe error handling apply to every write.

Code matches `[A-Za-z][A-Za-z0-9_-]{0,63}` (case preserved), statement is nonblank and ≤2000 characters, position is a strict JSON integer 1..100. Code and position are unique within a composition; at most 100 outcomes and 500 associations are authored by commands. Reordering is transactional with deferred position uniqueness. Mapping accepts exactly one of scalar `outcome_id` or a nonempty unique `outcome_ids` list (≤100); all targets validate before the batch commits. Criterion keys match `[a-z][a-z0-9_-]{0,63}` or the exact reserved `__part__`. The part must belong to an included published AssessmentVersion and the named criterion must exist in its frozen rubric. Membership replacement cannot strand mappings at commit.

Safe reads require the current curriculum grant plus teaching/administration scope in the named course. All changes additionally require current course administration, active CourseCurriculum approval and a draft parent. Publishing still requires the curriculum publisher grant. Authorizing membership, curriculum grant, actual course-administration grant and reuse approval are checked/locked in the command transaction; revocation during a root-lock wait cannot grant a stale write. Central role or service role alone gives no authoring rights.

Coverage returns `{content_version_id,revision,manifest_version,status,can_edit,outcomes,parts,unmapped_criteria,unmapped_outcome_ids,private_criteria_omitted}`. Outcomes expose `{id,code,statement,position,authored_by,revision}`, and coverage adds `associations`. Association fields are `{id,outcome_id,task_part_id,criterion_key,authored_by,revision}`. Parts expose assessment UUID/title, part UUID/key and choices `{key,name,private}`; no question marking, answer, full rubric or private description is included. Safe mapping lists/counts and coverage omit private-criterion associations **before pagination/count**. Coverage's `__part__` option is explicitly distinct from named criteria; whole-part associations cover those criteria only for the authoring coverage calculation.

`?projection=editor` on mapping/coverage reads is explicit and requires the full **current draft write** authority. It adds private stable criterion keys with a generic label, enabling an authorized author to tag them without loading private descriptions or answers. Published/retired versions and staff without combined write scope cannot request this projection. Ordinary/read-only projections always omit private criterion metadata and associations. Outcome statements themselves are authored public content; do not put answers in them.

Composition `clone/` accepts optional literal boolean `copy_outcomes` (default **false**) and optional `destination_course_id`. Explicit `true` within the same course copies independent draft outcome/mapping UUIDs with the cloning actor as provenance and the same exact part references. The guided UI action **Clone to revise outcomes** uses this policy. Cross-course clone requires both courses' current administration and reuse approval, rejects `copy_outcomes:true`, creates a separately numbered destination draft with `parent_id:null`, manifest version 1, shared exact content references and **zero local tags**. The UI labels this **Reuse without local outcomes**. Generic WP03 cloning retains its default untagged behavior.

## Manifest compatibility

`CourseContentVersion.manifest_version` defaults to 1 for old rows. Representation 1 and its ordinary public projection retain their exact WP03 shape: **no empty tag arrays or new version field are appended**. The original six synthetic manifest digests and public checksums are pinned in `backend/tests/wp03_golden.json`, captured before WP04 code changes. Existing published rows are never backfilled or rehashed.

Tag mutation opts a draft into representation 2; it remains 2 if tags are later removed. A new representation-2 canonical composition manifest has `schema_version:2`, all existing composition fields and `outcomes` / `outcome_mappings`. Outcome entries contain the fields above except revision, ordered by `(position,code,id)`; mappings omit revision and order by `(task_part_id,criterion_key,outcome_id,id)`. Exact IDs, local author provenance, statements, positions and references are frozen; timestamps/revisions stay outside the digest. Canonical UTF-8 encoding and SHA-256 remain unchanged. Publishing validates all links and PostgreSQL requires representation 2 if outcomes exist.

The safe representation-2 projection exposes `manifest_version:2`, outcomes and only visible associations. Public checksums exclude private associations and full private digests; adding a private-only association does not change the public checksum. Authoritative manifests include all associations. Published and retired outcome/mapping INSERT/UPDATE/DELETE fail in PostgreSQL, including direct ORM/SQL. Retirement preserves the authoritative and public hashes. To add outcomes to an old publication, explicitly clone, author and separately publish a new draft.

The UI preserves only selected public IDs in URL parameters and appearance in `holon-theme`. It provides draft editing, multi-outcome mapping, explicit destructive confirmations and a compact safe coverage preview. A direct refresh revalidates the selected course/version through the same scoped APIs. No learner activity, mastery, observation, recommendation, grade or external pedagogy record exists.

WP05 offering bindings can reference either composition manifest version. Distribution pins an exact included assessment and the composition in a separate delivery record. Delivery grants confer no private authoring or marking access. See [DELIVERY_CONTRACT.md](DELIVERY_CONTRACT.md).

## WP09 use of frozen rubrics

The native evaluator uses the published comparison, normalization and choice policy and the frozen part rubric. Automatic marking in v1 requires one automatic criterion covering the part. Other rubrics route to authorized review. Previously published questions and rubrics retain their digests. Code and artifact marking remains manual. See [EVALUATION_CONTRACT.md](EVALUATION_CONTRACT.md).
