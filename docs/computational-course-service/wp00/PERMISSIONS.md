# WP00 — Permissions and course isolation

**Status:** Proposed access contract · **Classification:** Internal – Vanguard Center
**Date:** 25 November 2026

**WP00-AM01:** LST-inspired native features, no LST integration or compatibility target.

The [Holon policy v2.0](../../../HOLON_SERVICE_INTEGRATION_POLICY.md), sections 2–3 and 6, establishes central identity, local permissions and collection scoping. No course access is inferred from central `SuperUser`, email domain, a role in a request, a theme preference or possession of an arbitrary UUID. Local roles below are proposals, not the legacy roles or a claim about deployed Auth provisioning.

## 1. Authorization sequence

1. Validate the cookie-only `session_id` UUID and the central Redis record through one shared DRF authentication component. Require active, well-typed identity; infrastructure outage returns 503 and denies access. Only Auth changes session lifetime.
2. Resolve the immutable Principal ID and **active local ServiceMembership with one effective service role**. `uq(principal_id)` prevents stacked role rows; old role values never remain effective through a union. Missing access produces 403 with guidance. Service provisioning is a separate machine endpoint, not implicit privilege creation during login.
3. Resolve the explicit course/offering context. Require an active Enrollment, TeachingAssignment, CourseAdministration or MentorAssignment appropriate to the action. Recheck time bounds and revocation on every protected request, including downloads and exports.
4. Build an authorized queryset with offering, section, recipient/owner and operation constraints. Apply search, filters, count, ordering, pagination and aggregation only after that scope. Query nested objects through this scoped parent; never fetch an arbitrary child then trust the URL's offering ID.
5. Validate writable field allowlists, same-offering FKs and workflow state. Derive learner, actor, ownership and role from the principal and scoped parents. Revalidate grants under the transaction locks for sensitive writes.
6. Serialize an operation-specific safe projection. Learner views omit hidden tests, marking secrets, other students' answers, confidential notes, private Judge diagnostics and unnecessary identity fields.

API 401 remains JSON; pages navigate to central login. Policy v2 says login/SSO currently lands on the portal: do not promise a `next` return behavior without Auth support. 403 service/no-course/withdrawn states must be useful and distinct from 503. No enrollment yields a course-selection empty state, not repeated login redirects.

## 2. Actor-role-resource matrix

`Own` always means active enrollment plus assignment/recipient entitlement in the selected offering. `Scope` means explicit active course/offering/section/group grants. No role has access outside its specified scope.

| Action/resource | Unauthenticated | Student | Mentor | Instructor | Course admin | Service admin | Central SuperUser alone | Service machine |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Minimal public health / central login link | Allow | Allow | Allow | Allow | Allow | Allow | Allow | Probe only |
| Identity / assigned-course summaries | Deny | Own | Own | Own | Own | Own service view | No service access without membership | Provisioning contract only |
| Course catalog/offering metadata | Deny | Enrolled scope | Assigned scope | Assigned scope | Managed course | Create/retire catalog; minimal metadata | Deny | Explicit maintenance task |
| Enroll, transfer, revoke learners | Deny | Deny | Deny | Read roster in scope | Manage within course | No learner record access by default | Deny | Allowlisted authorized import only |
| Teaching/mentor assignments | Deny | Deny | Own assignment view | View in scope | Manage scoped assignments | No course privilege by default | Deny | Explicit provisioning/import; never invent grants |
| Reusable drafts/private marking material | Deny | Deny | Deny unless separately granted | Requires CurriculumAuthorGrant | Requires CurriculumAuthorGrant | No implicit access | Deny | Fixed validated publish/import operation |
| Publish content / approve cross-course reuse | Deny | Deny | Deny | Publisher grant; reuse needs course approval | Approve course reuse; publish needs publisher grant | No implicit authoring power | Deny | Execute preauthorized publication only |
| Native outcome/mapping authoring (later) | Deny | Deny | Deny unless separately granted | CurriculumAuthorGrant plus administration/teaching scope for the composition's catalog course | Managed course plus author/publisher grant | No implicit access | Deny | No standalone pedagogical service |
| Outcome coverage / observed-performance reports (later) | Deny | Own permitted feedback only | Current assigned groups/review scope | Teaching scope; section-restricted | Managed course | No academic access by default | Deny | Authorized scoped report/export only |
| Release content / set accommodations | Deny | Deny | Read assigned release; no edits | Manage releases in teaching scope | Manage course releases | Deny | Deny | Authorized release/schedule operation |
| Start, save, submit attempt | Deny | Own assigned open release | Only as independently enrolled learner | Only as independently enrolled learner | Only as independently enrolled learner | Same rule | Same rule | Timeout finalization of existing eligible attempt |
| Learner responses / uploaded artifacts | Deny | Own, per feedback rules | Assigned groups and review privilege | Teaching scope; section-restricted | Managed course | Deny unless separate audited support entitlement | Deny | Exact job inputs only |
| Run browser samples | No protected assignment access | Own permitted samples | Sample content when authorized | Authorized preview | Authorized preview | No academic bypass | No academic bypass | Not applicable |
| Authoritative judge execution | Deny | Request via own submit, no direct Judge credential | Request evaluation only within review scope | Request in teaching scope | Request within course | Operational status only | Deny | Owner dispatch/Judge runtime identities only |
| Review/adjust academic evaluation | Deny | Deny | Explicit can_review; assigned group; no self-review | Scope and grader/instructor permission; no self-review | Scope; no self-review | Deny | Deny | Deterministic application of verified results, not human judgment |
| Gradebook / exports | Deny | Own published entries | Assigned results only, no bulk roster export by default | Scope; section filters enforced first | Managed course | No grade access by default | Deny | Fixed bounded authorized export/recalculation |
| Attendance / participation | Deny | Own published records | Read assigned scope if granted | Record assigned meetings | Manage managed course | Deny | Deny | Scoped approved import only |
| Forms / announcement delivery | Deny | Own recipients | Assigned recipients as permitted | Publish within teaching scope | Manage within course | Service notices only through separate nonacademic interface | Deny | Authorized delivery, never all-student discovery |
| Local staff/Django admin | Deny | Deny | Deny | No implicit Django staff | No implicit Django staff | Explicit local staff permission only | Deny | Not browser admin |
| Provisioning roles/users endpoint | Deny | Deny | Deny | Deny | Deny | Browser denied | Browser denied | Auth + dedicated provisioning token only |
| Internal async endpoint | Deny | Deny | Deny | Deny | Deny | Browser denied | Browser denied | Matching per-owner worker token + allowlisted task only |
| Judge callback/result ingestion | Deny | Deny | Deny | Deny | Deny | Browser denied | Browser denied | Verified Judge identity + bound signed receipt only |

`grader` is an explicit TeachingAssignment role with review/result access but no release/roster management. `teaching_assistant` defaults to assigned-meeting/roster support without grading; additional grading requires a separate explicit grant. A curriculum author is an orthogonal grant, not inherited from educator service membership. A central SuperUser can instruct Auth to provision an advertised service role through the **machine** provisioning flow; this does not directly authorize the SuperUser's browser against course data.

The proposed **single effective service-role** catalog is participant (own enrolled learner actions), educator (learner actions plus academic staff actions only with explicit scoped grants), or service_admin (operational actions plus any independently authorized scoped academic actions). Service admin alone never grants course instructor/grader rights. A person can be enrolled in one course and teach another using the same effective role and separate grants; this does not justify multiple membership/role rows. Current role, active status and resource grants are checked together on every request. A downgrade to participant denies staff operations even if historical assignment rows remain; changing a role never creates or revives scoped grants by itself.

Service-admin powers cover operational configuration and audited catalog bootstrap. CourseAdministration is explicitly granted to an initial course owner during approved bootstrap, then managed through scoped operations. A service admin cannot silently grant themselves course access through a generic user edit or Django admin. Emergency support access requires a future time-limited, reasoned, audited entitlement; disabled by default. Impersonation is deferred, so no participant JWT or local impersonation cookie is introduced.

## 3. Sensitive ownership map

| Record family | Required owner and access restriction |
| --- | --- |
| Principal, ServiceMembership | Current central identity for self view; dedicated provisioning identity for account linking; service admin sees only necessary administration metadata. |
| Cohort and CohortMembership | Institutional directory authority; course staff see only imported LearnerSet intersections, not unrestricted cohort membership. |
| Enrollment, periods, teaching assignments, groups and mentors | One offering/course owner; section/group narrows permissions; active membership checked at read and mutation. |
| Curriculum/version/question/test/resource | Curriculum grants and approved course reuse; course composition additionally requires the named catalog course's administration or teaching scope. Private marking requires author/grader permission; no other course's learner data. |
| Audience, releases, recipients and accommodations | Offering plus teaching scope or own recipient; accommodation rationale limited to authorized administrators, with learner-safe effective settings. |
| Attempts, responses, evaluations, review decisions | Offering plus enrolled owner; staff scope from attempt's recorded section and current grants; mentor must also cover the learner/release. Withdrawal/moves do not silently broaden scope. |
| Projects and aggregate submissions | Content grant for definitions; offering/recipient for delivery; every pinned child belongs to that learner and ProjectTaskDelivery. |
| Grades, adjustments, exports | Gradebook's offering and selected enrollment; own published feedback or scoped grader. Export jobs store initiating scope, revalidate at execution and download, and expire private artifacts. |
| Classroom Session, attendance, participation | Meeting's offering/section and recorded enrollment; no all-time global classroom counters. |
| Form responses and announcements | Offering and specific recipient; staff publish only to learners in their teaching scope. |
| ActivityEvent and later practice suggestions | Explicit offering/enrollment; no cross-course aggregation or ranking. Suggestions only link currently authorized exercises; no automatic unlock or inferred mastery. |
| Artifact | Exactly one scope root; delivery artifacts require matching owner/enrollment and parent response. Private tests never share learner-download capabilities. |
| JudgeJob, receipt and operational outbox | Owner API/machine operation; staff see safe status only; raw outputs/private suites remain protected. |
| LearningOutcome / OutcomeMapping (later) | Catalog-course-owned CourseContentVersion plus applicable author/publisher and course grants. Mappings target local outcomes in that version and included TaskParts/rubric keys. No creation merely from a global shared-question ID. |
| Observed-performance views / exports (later) | Scope attempts to offering, recorded section, enrollment and current actor grants **before** joining the attempt's pinned local mappings, grouping, searching, counting or exporting. Honor feedback dates and private-result projections. No observation ledger required. |
| Audit and historical archives | Separate read/audit entitlement, bounded purpose, logged access; migrated snapshots do not create current enrollments. |

An offering-wide TeachingAssignment may see historical sections in that offering. A section-specific assignment sees records carrying that section's historical snapshot, not every past record of a learner who has just transferred. Mentors require current valid GroupMembership and permitted task scope; transfers cannot grant retroactive access to another section's historical work. Course administrators may resolve exceptional history requests explicitly.

## 4. Browser, admin and machine boundaries

Browser writes require Django CSRF protection and exact trusted Origin/Referer validation. SameSite is supplementary. Production uses same-origin relative public API paths; configured direct-port local APIs require exact CORS origins and credentials. Server-side Next wrappers forward only approved central cookie/CSRF material to a fixed internal owner URL, never arbitrary destinations. Personalized responses are not placed in shared caches. Public assets render with a restrictive reviewed CSP; untrusted code/plots/files are never served as executable same-origin HTML.

Django admin, if enabled, lives under `/<slug>-api/admin/`, uses fresh Holon SSO plus active explicit local staff permissions on **every request**, and has a unique admin-scoped session cookie and separate CSRF cookie. The local cookie alone authenticates no business API. Central logout/revocation denies subsequent admin access even with that cookie. Academic models are excluded from unrestricted built-in superuser administration unless their scoped ModelAdmin/querysets/actions enforce this matrix.

Internal provisioning uses `Authorization: Bearer <HOLON_PROVISIONING_TOKEN>` with constant-time comparison and exact service ID. Worker uses a different per-owner token; Judge uses a third scoped workload/receipt verification mechanism. These tokens do not authenticate browser APIs and are not interchangeable. Public ingress must allow only approved resource/admin/health prefixes and must not route `/<slug>-api/internal/*`; network policy restricts direct workloads too. A broad catch-all API route would violate this requirement even if tokens are checked.

Auth's internal role catalog advertises one selected role per user. `PUT /users/<auth_id>/?service=<service_id>` links that immutable identity idempotently and updates one membership's validated role/status atomically, with AuditEvent history; it never appends another role row. Unknown roles, arrays/multiple roles and identity collisions fail before changing access. No course enrollment, staff grant, password or participant JWT is synthesized. Repeated identical provisioning is a no-op. A valid role/status change preserves academic records, rechecks current permissions immediately and never falls back to guessed roles. The dedicated provisioning token, current owner mapping and platform-source review gates remain required under Holon Policy v2.0.

## 5. Concrete threat cases

| Case | Required defense and expected result |
| --- | --- |
| E101 learner supplies COMP201's attempt/artifact ID under COMP101 URL | Scope parent first plus composite FKs; deliberate existence concealment returns 404 for foreign objects, never payload or distinguishing counts. |
| Section A instructor filters section B in a list/export | Intersect requested filter with authorized sections before count/search; no widening; 403 for explicitly disallowed section. |
| User passes their own Auth ID with another learner's enrollment ID | Derive owner from current principal and scoped recipient; reject mismatch. |
| Central SuperUser without local memberships requests grades | 403; no automatic local staff or Django superuser sync. |
| Mentor modifies group/reviewer assignments to see extra students | Mentor cannot manage assignments; course administrator required, with audited grant changes. |
| Revoked learner reuses a valid session or cached download link | Current membership checked; short-lived object capability bounded to safe TTL, no new grant after revocation. Strict immediate revocation uses API streaming/proxy. |
| Group moves between enqueue and export execution | Recheck effective actor grants before work and before delivery; job fails safely if scope no longer applies. |
| Stored filename includes `../`, HTML, executable script or private-test identifier | Server-generated storage keys, size/type policy, content disposition/nosniff, quarantine, parent authorization; reject arbitrary paths. |
| Browser posts a passing Judge result or worker/provisioning token | Reject at both network and credential boundary; only verified bound machine receipts can produce evaluations. |
| Another same-origin service has XSS | Service prefixes offer no security isolation; minimize unsafe rendering, CSP and private data projections; do not rely on path secrecy. |
| Private test data leaks through traceback, sample output or export | Separate private grading projection; redact hidden cases and bound outputs before serialization; regression tests inspect all learner/error/export responses. |
| User has a local admin cookie after central logout | Revalidate central session on admin access; deny without resetting or minting a central cookie. |
| COMP201 author reuses a COMP101 question ID to query/edit its outcomes | Require the destination course-owned content composition and local mapping; shared question permission does not confer mapping or learner-data access. |
| Outcome report count/export joins all question results before scoping | Scope by offering/section/owner and feedback eligibility first; mapping uses the recorded content version, never latest/global question mapping. |
| Provisioning educator then participant leaves additive roles | One membership row updated atomically; one effective role at access time, no residual staff access or academic-record deletion. |

These are acceptance scenarios to implement in later WPs, not tests run against a new service in WP00. Additional invariants and execution tests are enumerated in [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md).
