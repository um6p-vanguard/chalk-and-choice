# WP05 assessment delivery contract

Delivery connects exact published content to a course offering and explicitly selected learners. The browser routes are `/computorium/delivery` and `/computorium/releases`. The API routes below are relative to `/computorium-api/api/v1/`. See [API_CONTRACT.md](API_CONTRACT.md) for the shared cookie, origin, CSRF and error contract.

## Authority and visibility

| Actor | Access |
| --- | --- |
| Current course administrator or offering-wide instructor | Create bindings, author and freeze audiences, distribute and revise releases, manage recipients and add accommodations within the offering |
| Current section instructor | Bind offered course material and manage releases only when **every** selector falls in their granted sections. May select own sections and their groups. Recipient rows and counts are further intersected with current active enrollment in those sections. |
| Grader or teaching assistant | Academic support privileges under the existing rules. Delivery management requires an independent instructor or course administration grant. |
| Current mentor | Separate safe index for visible releases with an active recipient in the mentor's current group. The index includes title, offering and window only. |
| Enrolled account | Own visible assigned releases with an active local membership and current active enrollment period. Roles and access in other courses are evaluated independently. |
| Curriculum publisher, service administrator or central SuperUser | Delivery authority depends on the same explicit academic grants. Curriculum and marking permissions are checked separately by the authoring endpoints. |

Section instructors cannot use whole-offering and learner-set selectors. A group selector for them requires a section-owned group in an authorized section. A mixed audience is hidden from a staff member who cannot manage every selector. The same rules apply to nested details, preview, list counts and write replay. An unknown or out-of-scope nested ID receives a safe 404. An academically known offering without a management grant receives 403.

## Routes and payloads

Let `O = offerings/{offering}/delivery/`, `A = O/audiences/{audience}/`, `R = O/releases/{release}/`, and `P = R/recipients/{recipient}/`. Prefix concatenation below omits the duplicated slash.

| Method and path | Fields or result |
| --- | --- |
| GET `delivery/offerings/` | Managed offerings with `id,code,term,year,timezone,delivery_key` |
| GET `O/options/` | `{offering,whole_offering}` |
| GET `O/compositions/` | Approved published compositions with `id,number,manifest_version` |
| GET `O/sections/`, `O/groups/`, `O/sets/` | Scoped selector options with `id,name` |
| GET / POST `O/bindings/` | Binding list or create with `content_version_id` |
| GET `O/bindings/{binding}/assessments/` | Included published assessments with `id,title,number` |
| POST `O/bindings/{binding}/retire/` | Retire for future distribution. Requires offering-wide authority. |
| GET / POST `O/audiences/` | Audience list or create with `name,targets` |
| GET / PATCH `A` | Read audience or replace `name,targets` |
| GET `A/preview/` | `{count,revision}` for current eligible enrollment union |
| POST `A/freeze/`, `A/remove/` | Freeze selectors, or remove an unreferenced draft with offering-wide authority |
| GET / POST `O/releases/` | List or create draft with `release_key,content_binding_id,assessment_version_id,audience_id` and all policy fields below |
| GET / PATCH `R` | Detail including scoped `recipient_count`, or replace the policy fields |
| GET `R/revisions/` | Append-only policy history with `number,audience_id,effective_at` and policy fields and status |
| POST `R/distribute/` | Freeze and snapshot. Also requires `expected_audience_revision` from the preview. |
| POST `R/open/`, `R/close/`, `R/cancel/`, `R/archive/` | Controlled lifecycle transitions |
| GET `R/recipients/` | Scoped paginated assignment history, including revoked records |
| POST `R/add/` | Explicitly add current eligible enrollments absent from the snapshot |
| GET `P` | Assignment, effective policy and latest accommodation ID/adjustment fields |
| POST `P/revoke/` | Revoke existing assignment |
| POST `P/accommodations/` | Create or supersede with `extra_seconds,deadline_extension_seconds,extra_attempts,reason_code` and optional `supersedes_id` |
| GET `assigned-releases/`, `assigned-releases/{release}/` | Own safe assignments. Student detail uses release ID. |
| GET `mentor-releases/` | Safe release summaries for current groups |

Every collection uses `{count,next,previous,results}`, with default page size 25 and maximum 100. Audience previews deliberately return a count only. Staff binding detail fields are `id,revision,content,effective_at,retired_at`. Audiences expose `id,name,revision,frozen_at,targets`. Staff releases expose `id,revision,key,assessment,content,offering,audience_id,binding_id,window` and the policy/state fields. A recipient row exposes `id,enrollment_id,name,assigned_revision,assigned_section,revoked_at`. The privileged recipient detail adds effective window, deadline, duration and attempt limit, plus the latest adjustment. The learner projection exposes `id,title,instructions,offering,assigned_section,visible_from,opens_at,closes_at,duration_seconds,attempt_limit,window,available_to_take`. In WP06 the last flag reflects current start or resume eligibility. See [ATTEMPT_CONTRACT.md](ATTEMPT_CONTRACT.md). Staff and learner representations exclude private marking, hidden tests, full digests and accommodation reason codes.

All commands require a nonblank `reason` of at most 2,000 characters and a UUID `request_id`. Existing record commands also require positive integer `expected_revision` for the binding, audience or release. Recipient commands use the **release** revision. Typed JSON is capped at 64 KiB. Create, update and actions return HTTP 200 with `id,revision`, plus `status` on release receipts and `added_count`, `recipient_id` or `accommodation_id` when applicable. An identical authorized retry returns the original receipt. Stale revisions, incompatible state and conflicting replay return 409. Schema and semantic mistakes return 422. Protected requests retain safe 401/403/404/503 and correlation IDs.

## Audiences and assignment history

Audience `name` is nonblank and at most 255 characters. Submit 1–40 distinct selectors, each `{"kind":"whole"}` or `{"kind":"section"|"group"|"learner_set","id":"<uuid>"}`. There is no implicit whole-offering selection. A selector resolves against the offering and actor's scope before counting. Eligible enrollment periods are currently active and belong to an active enrollment and local service membership. Group membership must also be current, unrevoked and compatible with the current section. Overlap resolves to a set union.

Distribution compares both revisions, freezes selectors and performs a single PostgreSQL recipient insert from the current eligibility query. The snapshot includes the original section and assignment revision. An empty initial snapshot conflicts and rolls back. A later enrollment, section transfer or membership change leaves prior rows intact. A transfer preserves a previously assigned release if current local service access and enrollment still hold. It does not create a new assignment. `add/` deliberately adds all newly eligible enrollments for the frozen audience, excluding every previously assigned enrollment including revoked entries. A revoked identity needs a separate release for future assignment. Enrollment withdrawal and service deactivation deny the next learner read.

## Time and state

`release_key` matches `[a-z][a-z0-9_-]{0,127}`. Supply all policy fields:

| Field | Validation |
| --- | --- |
| `visible_from,opens_at,closes_at` | ISO 8601 datetime with offset or Z. UTC instants must satisfy visibility ≤ opening < closing. |
| `duration_seconds` | Null for unlimited or integer 1–31,536,000 |
| `attempt_limit` | Integer 1–1,000 |
| `cooldown_seconds` | Integer 0–31,536,000 |
| `grade_policy` | `highest`, `latest`, `first`, `manual` |
| `feedback_at` | Null for withheld, or an explicit offset timestamp at or after closing |

The API interprets the supplied offset and stores UTC. Ambiguous local dates require the caller to choose the offset. The UI displays the offering's timezone independently and labels the expected input. Release windows may overlap intentionally. Distribution selects stored `scheduled` or `open` based on the opening instant. The current `hidden/upcoming/open/closed` window is derived at read time. A scheduled release can be marked open within its window. Staff can close a distributed release, cancel a draft or distributed release, and archive a closed or cancelled release. Cancellation and archiving remove learner visibility. Explicit closure terminates the window even when an adjustment extends the deadline. A revision applies to future delivery policy while preserving authored version and assignment identity. WP06 captures effective policy at start. Explicit closure blocks new starts and eligible drafts may finish by their captured deadline. Cancellation and archiving make drafts read-only. See [ATTEMPT_CONTRACT.md](ATTEMPT_CONTRACT.md).

Accommodation fields are integer deltas. Duration and deadline deltas range from 0 to 31,536,000 seconds and additional attempts from 0 to 1,000. At least one delta must be positive. Extra duration requires a finite base duration at grant time. Reason codes are `accessibility`, `approved_extension`, `technical_interruption` and `administrative`. Use a nonconfidential change reason. Each new record supersedes the latest effective record for the same recipient, with all deltas unchanged or increased. Only the latest effective record is added to the current base policy. Revoked or currently ineligible assignments cannot receive a new accommodation.

## Database and publication boundary

Both manifest versions can be bound. Binding creation and draft/distribution source checks require the same catalog course, current reuse approval and exact included published assessment. Retiring the binding or authored sources blocks new distribution while retaining existing pinning. The database enforces offering composite keys, exact membership, typed revisions, frozen selectors, immutable source pins and append-only accommodation history. Delivery commands take the offering lock and recheck current actor grants before writing. Momentary deadlocks or database constraint conflicts return safe 409.

WP05 provides release preparation and assigned visibility. WP06 adds the learner submission journey. WP07 permits starts for published artifact profiles supported by the configured private backend. Evaluation, grading, execution and Worker registration remain subsequent work. See [ARTIFACT_CONTRACT.md](ARTIFACT_CONTRACT.md).
