# WP02 preflight

Date: 25 November 2026. Recorded before WP02 application changes.

Repository HEAD is `1c0225f1eb5232d7e325cbdf610bfc0d8b17a6e2`. Existing architecture/policy, `computorium/` and `docs/` are untracked; tracked files are clean. A SHA-256 baseline of all 148 existing tracked/untracked source documents was captured outside the repository. Existing work will be extended in place, not replaced/reset. No applicable AGENTS.md was found in the workspace/ancestor chain or inspected platform Auth/deployment directories. No delegation is authorized or used.

The supplied WP02, governing Holon policy v2.0, amended WP00 domain/ERD/permissions/plan/risks/native pedagogy, WP01 preflight/report and actual source/migrations/tests were inspected. WP00-AM01 continues to exclude external pedagogy compatibility and outcomes. Legacy Flask and shared platform services remain outside the change boundary.

Current Holon checkout remains `/home/jalal/Documents/SASE_INTRA`, HEAD `f84d2d5eb2f17d6dc415684301fb4507d3128dd6`; service root is its nested `SASE_INTRA/`. `auth/app/service_management.py` and `auth/SERVICE_MANAGEMENT.md` retain dedicated Bearer provisioning, exact service slug, roles catalog and PUT user identity/single role/active boolean. Computorium is absent from OWNERS and the portal catalog. No live registration or shared Redis access is authorized. Existing provisioning remains opt-in and absent from public Routes. The policy User/SuperUser versus source Observer-role mismatch remains fail-closed.

Baseline validation uses a new disposable PostgreSQL 17 container, loopback 55439, tmpfs data, no shared volume. The unchanged backend suite reports 74 passed and one optional runtime-role check skipped until a separate restricted-role database is initialized. Source-level baseline remains the WP01 75-test suite. Frontend baseline production build/browser checks will also be executed before changing frontend source.

Selected WP02 rules: only an explicit current course administrator mutates academic resources; section staff have bounded current roster reads; mentors see eligible current members of their assigned groups. Service-admin alone may manage explicitly local cohort records but gets no academic roster/grant powers. Cohorts never provision/enroll users. Learner sets are explicit single-offering selections. No institutional source or sync protocol is available/assumed.

Loss of active staff eligibility will atomically revoke teaching, mentor and course-administration grants, including future grants. Reupgrade/reactivation requires separately authorized new grants, never reopening old rows. Academic mutations will use reason, UUID request ID and optimistic revision under a scoped offering lock; retries replay an audited result, conflicting/reused requests fail safely. Section changes close incompatible group memberships in the same transaction. Historical period visibility remains tied to each period's recorded section.

Names/prefixes remain provisional. No course-creation API, unrestricted Django admin, assessment/outcome/grade/Worker/Judge feature, production registration or WP03 work is authorized by this implementation.
