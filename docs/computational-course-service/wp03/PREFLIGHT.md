# WP03 preflight

Date: 25 November 2026. Recorded before authoring source changes.

Repository HEAD remains `1c0225f1eb5232d7e325cbdf610bfc0d8b17a6e2`. Architecture, policy, service and documentation are untracked; tracked source is clean. A 161-file SHA-256 starting manifest was captured outside the repository. A versioned Git checkpoint was recommended, without staging/committing/resetting user work. No applicable AGENTS.md was found in the workspace/ancestor chain. No delegation is authorized or used.

The supplied WP03, Holon policy v2.0, amended WP00 domain/ERD/permissions/risks/plan/native pedagogy/changelog, WP01/WP02 reports and actual models, migrations, scopes, services, retry/audit infrastructure and frontend were inspected. Existing immutable academic identity/history and one-role membership rules remain binding. Root policy, Flask, previous work-package documents and shared Holon remain protected.

Regression baseline uses a new PostgreSQL 17 container, loopback 55439, tmpfs, no shared volumes. All 105 WP02 backend tests passed in 8.59 seconds including the separate restricted-runtime-role connection. The unchanged Next production build passed; the 17-test Chrome baseline uses the existing guarded Django test harness and disposable seeded database. Final baseline browser output is recorded in the completion report.

Selected additions follow WP00's eleven authoring entities without a QuestionDefinition tree. QuestionVersion's curriculum/stable_key/number is its stable family; curriculum root locks allocate versions. AssessmentDefinition owns assessment numbering. InstructionalResource gains the same draft/published/retired lifecycle for a coherent minimal editing workflow. No test-suite/artifact/outcome/binding/release placeholder is added.

Curriculum author/publisher grants are orthogonal to teaching and course administration. An explicit audited operator bootstrap creates an initial curriculum/publisher; subsequent publisher grant operations cannot self-escalate. Composition publication requires current curriculum publisher permission, explicit course administration and active CourseCurriculum approval. Private marking reads additionally name an authorized course scope; ordinary author previews are allowlisted public projections. Students have no authoring surface before releases exist.

All payloads/criteria are bounded and versioned. Points/tolerances use canonical decimal strings, not mixed JSON numbers. Code drafts may state automatic intent, but publication rejects automatic code until later trusted immutable test/runtime contracts exist. Manual code publication performs no execution. Publication pins exact published version IDs/digests with deterministic canonical hashes; public hashes/projections exclude private marking to prevent answer-dictionary leakage. Database guards freeze published roots and nested children, and controlled retirement is audited.

Migrations are additive. No changes to old migrations, delivery/enrollment semantics, production Auth/ingress, Worker/Judge or WP04 are authorized. Live Holon registration remains disabled and unverified.
