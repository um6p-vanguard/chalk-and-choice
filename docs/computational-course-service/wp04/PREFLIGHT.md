# WP04 preflight

Date: 27 November 2026. Recorded before WP04 application changes.

HEAD is `1c0225f1eb5232d7e325cbdf610bfc0d8b17a6e2`; the service/docs/policy/architecture remain untracked, tracked source clean. A 179-file starting SHA-256 manifest was captured. No applicable AGENTS.md was found in the workspace/ancestor chain. No staging, reset, shared-stack write or delegation is used.

The governing Holon policy v2.0, amended WP00 domain/ERD/permissions/native pedagogy/risks/plan/changelog, prior WP01–WP03 reports and actual WP03 models, serializers, services, SQL guards, fixtures and Next components were inspected. The current domain has 28 models. The authoring root and actual grants are locked/rechecked; composition writes currently require curriculum author/publisher plus explicit course administration and active reuse approval. WP04 preserves that established write boundary; staff with read scope may inspect safe coverage.

Baseline: a new PostgreSQL 17 tmpfs container on loopback 55439, separate initialized migration/runtime roles, synthetic academic/authoring fixtures. The unchanged backend suite passed all 147 tests in 16.72 seconds; unchanged Next production build passed. The unchanged 22-test real/intercepted Chrome suite passed in 27.8 seconds before frontend changes. No shared Auth Redis, learner data or production database is used.

Before changing manifest code, six WP03 deterministic fixture manifests, stored SHA-256 digests and public checksums were captured from the real baseline database. They use schema_version 1, sorted compact UTF-8 JSON, explicit decimal strings and exact member IDs/digests. The WP03 public composition representation omits tags entirely. Both representations will remain byte-equivalent for existing schema-1 publications, rather than adding empty arrays retroactively.

Only LearningOutcome and OutcomeMapping are added. An explicit manifest_version column on CourseContentVersion defaults existing rows to 1. Tagged new publications use representation 2; untagged publications remain valid in representation 1. Published roots retain the existing immutable guard. Same-course clone explicitly copies independent draft tag rows; cross-course reuse creates a separate composition with no copied local tags. No cross-course implicit clone or equivalence is introduced.

Outcome/mapping writes will reuse the authoring command's current membership/root/grant locks, request replay and audit. PostgreSQL will enforce same-parent outcomes, included assessment/part membership, published criterion keys, draft-only edits and no dangling mappings after membership changes. Coverage is authoring-only; ordinary projections omit private criteria. An explicit draft-editor projection requires the full write permission and never returns marking answers/contracts.

Legacy Flask, old migrations, previous WP documents and shared Holon are protected. Live registration remains disabled. No observation ledger, external pedagogy, releases/attempts/evaluation/grades, storage, Worker/Judge or WP05 is authorized.
