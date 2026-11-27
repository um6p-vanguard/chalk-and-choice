# Academic administration and authoring API

WP03/WP04 use the separate [authoring route/action matrix, typed grammar, native outcomes and publication contract](AUTHORING_CONTRACT.md). Composition-local outcomes, criterion/whole-part associations and safe authoring coverage use the existing course/curriculum prefix and command revision/audit rules. They use the same central-cookie/CSRF/error and pagination boundaries below. The authoring frontend is `/computorium/authoring`; curriculum grants remain independent of the academic grants in this matrix. Content publication creates no delivery records.

All business routes below are relative to the provisional `/computorium-api/api/v1/`. Authentication is the central HttpOnly session cookie plus current local membership. Collection queries are scoped before search/filter/count/page; default page size is 25, maximum 100. List responses are `{count,next,previous,results}`. Nonexistent and foreign nested IDs share safe 404 behavior.

WP05 adds scoped offering bindings, audiences, release revisions, recipient snapshots and accommodations. Assigned learner reads use current academic access plus the immutable recipient assignment. See [DELIVERY_CONTRACT.md](DELIVERY_CONTRACT.md) for the route and command matrix.

WP06 adds learner-only take, numbered attempt, draft response and immutable submission endpoints under the assigned release. See [ATTEMPT_CONTRACT.md](ATTEMPT_CONTRACT.md).

WP07 adds scoped binary upload, metadata and verified private download under the learner attempt. See [ARTIFACT_CONTRACT.md](ARTIFACT_CONTRACT.md).

## Operation policy

| Operation | Participant | Current instructor/TA | Current grader | Current mentor | Explicit course administrator | Service_admin alone |
| --- | --- | --- | --- | --- | --- | --- |
| Context / offering metadata | Own enrollments | Own teaching + enrollments | Own grant + enrollments | Assigned group offering + enrollments | Managed course offerings | No automatic academic scope |
| Current roster | Deny | Assigned section; whole offering only with explicit null-section grant | Deny | Group members only | Managed offering | Deny |
| Historical enrollment periods | Deny | Recorded section per period, using current grant | Deny | Deny | Managed offering | Deny |
| Academic writes: metadata, enrollment, staff/group/mentor grants and learner sets | Deny | Deny | Deny | Deny | Managed offering only | Deny |
| Teaching grants | No authority from enrollment | Own current grants | Own current grants | No implicit grants | Current + historical grants in offering | Deny |
| Groups/members | No roster authority from enrollment | Own section groups; current eligible members | No group authority from grader alone | Own current assigned groups; eligible members only | Managed offering | Deny |
| Academic audit | Deny | Deny | Deny | Deny | Selected offering and course-level audit metadata | Deny |
| Explicit local cohorts | Deny | Deny | Deny | Deny | Only if independently service_admin | Local directory only |
| Internal provisioning | Browser denied | Browser denied | Browser denied | Browser denied | Browser denied | Browser denied |

CourseAdministrationPolicy, RosterReadPolicy, MentorGroupReadPolicy and LocalCohortPolicy are separate backend policies. Current staff service eligibility and explicit resource grants are both required. Central SuperUser adds no power. Teaching in one course and enrollment in another remain independent. No public course-creation or course-administrator self-appointment endpoint exists; the audited operator bootstrap remains the initial-owner path. No export, grading or review endpoint is implemented.

## Read/write routes

| Path | Methods | Projection or command |
| --- | --- | --- |
| `context/` | GET | Own context and masked CSRF token |
| `offerings/` | GET | Authorized offerings; q/course/section filters |
| `offerings/{o}/` | GET | Scoped detail, revision and visible sections |
| `offerings/{o}/metadata/` | PATCH | Offering metadata allowlist |
| `offerings/{o}/sections/` | GET, POST | Scoped section list / create |
| `offerings/{o}/sections/{s}/` | GET | Existing scoped detail |
| `offerings/{o}/sections/{s}/metadata/` | PATCH | Section code/title/status |
| `offerings/{o}/roster/` | GET, POST | Current scoped periods/learner names; q/section filters / enroll provisioned central ID |
| `offerings/{o}/enrollments/{e}/` | GET, POST | Authorized historical periods / status or section transition |
| `offerings/{o}/staff/` | GET, POST | Staff grants / grant instructor, grader or TA |
| `offerings/{o}/staff/{g}/revoke/` | POST | Revoke retained grant |
| `offerings/{o}/groups/` | GET, POST | Scoped groups / create offering or section group |
| `offerings/{o}/groups/{g}/members/` | GET, POST | Current eligible members / add enrollment |
| `offerings/{o}/groups/{g}/members/{m}/revoke/` | POST | End group membership |
| `offerings/{o}/groups/{g}/mentors/` | GET, POST | Own current mentor grants (administrator: history too) / grant educator |
| `offerings/{o}/groups/{g}/mentors/{m}/revoke/` | POST | Revoke mentor grant |
| `offerings/{o}/learner-sets/` | GET, POST | Administrator's explicit populations / create |
| `offerings/{o}/learner-sets/{s}/members/` | GET, POST | Selected enrollments / add active same-offering enrollment |
| `offerings/{o}/audit/` | GET | Bounded safe audit projection, no identity documents/tokens/body hashes |
| `cohorts/` | GET, POST | Local service-admin directory / create explicitly local cohort |
| `cohorts/{c}/members/` | GET, POST | Local cohort history / add already known Principal |
| `cohorts/{c}/members/{m}/close/` | POST | Close temporal directory membership |

Public shell `/computorium/administration?offering={o}` preserves the namespace and chosen offering on refresh. API responses include only the required IDs/display names, statuses, section/grant interval and revision metadata; rosters do not expose emails. Historical period projection omits private transition reasons; only scoped administrators can read audit reasons. Mentors receive no general roster or prior-section history. The `can_review` flag is retained authorization data; no review operation exists in WP02.

## Typed command bodies and conflicts

Every POST/PATCH includes nonblank `reason` (up to 2000 characters) and UUID `request_id`. Updates/revocations also require positive integer `expected_revision`. Unknown fields, including actor/owner/authorization overrides, are rejected. The API derives actor and parent scope from the authenticated principal and URL. A known target principal ID in enrollment/grant commands identifies the intended recipient; it confers no caller authority.

| Command | Additional fields |
| --- | --- |
| Offering update | Any of academic_year (1900–2200), term, delivery_key, starts_at, ends_at, timezone (IANA), status (planned/active/closed/archived) |
| Section create / update | Create: code, title; update: code/title/status (active/closed) |
| Enroll | principal_id (strict positive JSON integer), optional section_id UUID/null |
| Transition enrollment | status (active/suspended/withdrawn/completed), section_id UUID/null |
| Teaching grant | principal_id, role (instructor/grader/teaching_assistant), optional section_id and future valid_until timestamp |
| Study group | code, title, optional section_id |
| Group/learner-set member | enrollment_id UUID |
| Mentor grant | principal_id, can_review (literal JSON boolean), optional future valid_until |
| Learner set | name; selection is explicit, no implicit cohort expansion |
| Local cohort | name, optional admitting_year; source is fixed to local |
| Cohort member | principal_id; creates no account, service role or enrollment |
| Revoke / close | Only reason, request_id and expected_revision |

Valid writes return `{id,revision}` and append a reasoned audit event atomically. All academic commands lock the scoped offering, check current local eligibility/grants and lock affected records. Per-actor locking plus unique `(actor,request_id)` audit keys makes identical retries return the recorded result. A changed payload with the same request ID returns 409. Expected revisions detect competing transfers; a failed transaction rolls back periods, group changes and audit together. Database deadlock/constraint/lock conflicts return a safe 409 with no database details. Clients must keep the same request ID/body when retrying an uncertain result and refresh after revision conflicts.

Enrollment transfer closes the previous `[start,end)` period and appends its successor. It closes incompatible section groups in that transaction; withdrawal/suspension/completion close all current group memberships. Reactivation does not reopen old group memberships. Staff reads of historical periods use their recorded section, so later section-B rights do not reveal section-A periods. New records still require current authorization.

Loss of staff eligibility—role becomes participant or membership becomes disabled—runs a database trigger in the same provisioning transaction. It revokes current/future TeachingAssignment, MentorAssignment and CourseAdministration rows, increments revisions and appends scoped machine audit events. Closed history stays retained, and reupgrade/reactivation needs a new explicit grant interval. Migration also terminates pre-WP02 ineligible grants. Expired/revoked rows cannot reopen in place.

Errors are safe JSON with correlation IDs: 401 invalid central session; 403 missing membership/operation or CSRF/origin denial; 404 absent/foreign scoped parent or child; 409 revision/idempotency/relational conflict; 422 typed/semantic command failure; 503 unavailable identity service. Unsupported methods retain 405. Browser writes send the context CSRF token as `X-CSRFToken` and require an exact trusted Origin. Never send provisioning credentials to these routes.

The unchanged private owner paths and full credential inventory are in [INTEGRATION.md](INTEGRATION.md). Live Auth registration and internal routing remain separately gated.

## WP09 review and evaluation feedback

The review collection and detail routes use the business v1 prefix. They enforce current educator and scoped review grants before counting, reading submitted answers or recording a decision. Staff may explicitly request authorized private marking. Learners use their existing assigned attempt detail and receive feedback only under its captured release policy. See [EVALUATION_CONTRACT.md](EVALUATION_CONTRACT.md) for schemas, errors, paging and access boundaries.
