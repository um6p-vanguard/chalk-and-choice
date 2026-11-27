# WP00-AM01 — Amendment changelog and validation

**Project:** Computorium (provisional) · **Owner:** Vanguard Center
**Classification:** Internal · **Date:** 25 November 2026 · **Mode:** Documentation only

**LST-inspired native features, no LST integration or compatibility target.**

Computorium is independent. The owner-supplied WP00-AM01 amendment supersedes earlier LST-specific design, compatibility, export and inference requirements. It preserves Django/DRF, a separate Next frontend, PostgreSQL, academic scope isolation, immutable submissions/evaluations, Holon Policy v2.0, one effective service role and dedicated provisioning credentials, shared Worker orchestration and a separately isolated reusable Judge. No application code, migrations, database, deployment, extraction or production system was changed. WP01 was not started.

## 1. Files updated and precedence

| Artifact | Change |
| --- | --- |
| [TARGET_DOMAIN.md](TARGET_DOMAIN.md) | Removes the external-pedagogy model; defines two optional native authoring tables; course-owned content compositions and immutable attempt mapping context; one ServiceMembership row/effective role per principal. |
| [TARGET_ERD.md](TARGET_ERD.md) | Replaces imported-pedagogy graph with a compact outcome/criterion mapping and existing assessment/review records; corrects single membership cardinality. |
| [NATIVE_PEDAGOGY.md](NATIVE_PEDAGOGY.md) | New product requirements, minimal schema/constraints, two computing examples, scoped derived reporting and phased backlog. Replaces `LST_EVIDENCE.md`, which is removed. |
| [DECISIONS_AND_RISKS.md](DECISIONS_AND_RISKS.md) | Supersedes external-publication ADR, removes its gates and replaces compatibility risks with native scope/overengineering risks; preserves actual Holon gates. |
| [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md) | Removes the external adapter WP, introduces native authoring/reporting WPs, reconciles WP01–WP17 and 36 scenarios; no outcomes required in WP01. |
| [PERMISSIONS.md](PERMISSIONS.md) | Adds native outcome authoring/report/query scope and single-effective-role/provisioning semantics; removes external evidence permissions. |
| [ASSESSMENT_AND_JUDGE.md](ASSESSMENT_AND_JUDGE.md) | Keeps independent Judge/numerical/private-test/provenance contracts; clarifies native rubric criteria and review granularity without mapping-dependent execution. |
| [DATA_DISPOSITION.md](DATA_DISPOSITION.md) | Preserves all 28 migrate/archive categories, attachment/rehearsal/rollback policies; removes external/mastery conversion assumptions and forbids fabricated native performance from old grades. |
| [AS_IS_INVENTORY.md](AS_IS_INVENTORY.md) | Sections 1–4 are byte-for-byte unchanged: source inspections, fingerprints, all 28 models, 107 routes and behavioral findings. Only forward-looking sections 5–7 amend scope/gates. Historical LST inspections remain historical evidence, not active dependencies. |
| `WP00_AM01_CHANGELOG.md` | This amendment record, explicit precedence, preserved service-role correction, exact validation commands/results and snapshot-based diffstat. |

Repository discovery used `rg --files --hidden` (excluding Git, uploads, vendored survey assets and environments) and `git ls-files '*WP00*' '*WP01*' '*wp00*' '*wp01*' '*AGENTS.md'`. The actual package is `docs/computational-course-service/wp00/`. No separate `WP00_DOMAIN_AND_SCHEMA.md`, `WP00A_CODEX_PROMPT.md`, WP00A review or WP01 prompt file was found in this repository; none was invented or claimed updated. The supplied amendment and this package govern forward-looking implementation instructions. If a previous prompt is later supplied, its incompatible pedagogical instructions are superseded by AM01 before use; its unrelated permission/platform corrections remain required.

The package and root reports/policy are currently untracked, so a normal `git diff --stat` does not show their edits. The amendment baseline was copied to `/tmp/computorium-wp00-am01-before` before editing, and a protected-source SHA-256 manifest was written to `/tmp/computorium-wp00-am01-protected.json`. The no-index diffstat below describes the actual amendment, without staging anything or modifying Git metadata. These temporary files contain documentation/source fingerprints, not student data.

## 2. Removed, retained and deferred

**Removed from active requirements:** the LST Item/Resource/Instance ontology, OR-of-AND prerequisite schema, publisher/canonical-ID/version feeds, transformation/reference adapters, receiver/export contracts, compatibility fixtures, integration gates, inference dependencies and external-only WPs. Removed entities include `PedagogicalPublication`, `CapabilityReference`, `PrerequisiteClause`, `PrerequisiteTerm`, `PublishedResourceReference`, `PublishedInstanceReference`, `ResourceCapability`, `ContentPedagogyBinding`, `OutcomeCapability`, `EvidenceMapping`, `EvidenceMappingTarget`, `LearningEvidence` and `EvidenceExportReceipt`. Their names here are a removal ledger, not a proposed schema. There is no dormant replacement adapter/field/endpoint or reserved integration WP.

**Retained:** local content/rubric/test/runtime version identities and correctness digests; course/offering/section/enrollment boundaries; immutable numbered work and evaluations; audited criterion reviews and grades; real Judge isolation; central cookie Auth; shared Worker/outbox/receipts and internal-route/token separation; private artifacts; the complete legacy audit and all 28 data dispositions. No legacy records are deleted or reinterpreted as mastery.

**Deferred or omitted:** mandatory observation materialization, concept-prerequisite relations and automated practice rules. Existing project/task dependencies serve progression. No inferred knowledge state, mastery probability or automatic unlocking from grades is selected. A future observation cache/ledger needs measured query/reproducibility justification; native targeted practice needs a specific instructor-approved deterministic UX. No future LST integration WP exists unless a new product-owner decision explicitly commissions one.

## 3. Native sequence and model justification

1. **WP01:** identities, a single effective service role, academic scope and thin frontend; no outcome tables.
2. **WP03:** stable criterion keys in existing native TaskPart.rubric and immutable content/test contracts.
3. **WP04:** LearningOutcome states a local learning goal; OutcomeMapping links a part/criterion to one or more such goals. Both inherit publication/versioning from the existing course-owned CourseContentVersion. These are the only added native pedagogy tables.
4. **WP09:** existing EvaluationPart stores typed criterion_results; ReviewDecision can identify a criterion without overwriting earlier evaluation records.
5. **WP12:** authorized coverage/performance queries join those retained records through the attempt's pinned mapping context. State attempt/evaluation/as-of/denominator rules. No observation table needed by default. Optional later deterministic practice must obey the same access rules.

CourseContentVersion gains a catalog-course owner; underlying QuestionVersion/AssessmentVersion remain reusable across courses. Each course explicitly selects its own composition and mappings; offerings of the same course can reuse a published composition. Cross-course clone omits local outcomes/mappings. Local report results therefore do not depend on global question-ID joins or another course's learners. Binary-search reasoning versus implementation and Newton convergence/tolerance/failure handling remain separately reportable.

## 4. Preserved one-effective-role and provisioning correction

The earlier schema's `uq(principal_id,role)` allowed additive membership roles. AM01 explicitly preserves the required correction: **uq(principal_id)**, one effective ServiceMembership role/status, idempotent immutable-ID linking and an atomic validated role update, with audit history. No role arrays, extra role rows or union of old/new roles. Course enrollments, TeachingAssignment, MentorAssignment and content grants are separate scope, not additional service roles. Central SuperUser alone grants no academic or local staff permission.

Provisioning still uses Auth's dedicated shared `HOLON_PROVISIONING_TOKEN`, exact service ID, live advertised role catalog and constant-time verification; it does not accept browser/Worker/Judge credentials as a substitute. Unknown/multiple roles and identity collisions fail before writes. Role change/deactivation preserves academic history and is checked on subsequent protected access. Current Auth owner registration/provisioning implementation and advertised role policy remain actual platform gates; no missing WP00A source is fabricated as evidence.

## 5. Validation commands and results

From `/home/jalal/Documents/chalkndchoice`, the exact amendment validator command is:

```sh
python /tmp/validate_wp00_am01.py
```

The temporary validator uses only the Python standard library plus read-only Git comparisons. It parses source AST without importing the app, checks document links/line anchors, fenced JSON, Markdown tables, Mermaid relationships/entity references and WP graph, native model-field agreement, single-role semantics, absence of obsolete active contracts, scenario IDs, source inventory/catalog/disposition preservation, and all 67 protected source/policy fingerprints. It also runs `git diff --no-index --check /dev/null <document>` for each document. Source checks deliberately exclude the permitted forward-looking audit corrections and the removal ledger above; historical audit facts are preserved, not misclassified as active requirements.

<!-- VALIDATION_RESULT_START -->
```text
PASS: 10 Markdown files; 189 local links/line anchors; 67 table blocks; 2 JSON examples.
PASS: 7 Mermaid blocks structurally checked; 136 ER relationships use declared target entities; 17-WP dependency graph is acyclic.
PASS: native model fields and one-effective-role/provisioning rules agree; obsolete active entities/contracts absent; 36 scenario specifications.
PASS: inventory sections 1–4 byte-identical; 28 model/107 route entries; all 28 disposition categories unchanged.
PASS: 67 source/policy/report fingerprints unchanged; Markdown whitespace clean; tracked runtime/deployment diff empty.
LIMIT: Mermaid not rendered; scenarios not executed; no application/database/deployment or external pedagogical service run.
```
<!-- VALIDATION_RESULT_END -->

Additional exact Git commands:

```sh
git diff --check
git diff --stat
git diff --no-index --stat -- /tmp/computorium-wp00-am01-before docs/computational-course-service/wp00
```

`git diff --check` passes; the ordinary tracked diff/stat is empty because these documents were already untracked. Exit code 1 from the no-index comparison means documented differences were found; it is expected, not a failed validation. No files were staged. Mermaid diagrams receive structural/reference checks, not renderer/layout validation. Acceptance scenarios are future test specifications; no application, database, Compose, Judge or external pedagogical service was run or mocked here.

## 6. Git diffstat for the amendment

<!-- DIFFSTAT_START -->
```text
 .../wp00}/ASSESSMENT_AND_JUDGE.md                  |  16 ++-
 .../wp00}/AS_IS_INVENTORY.md                       |   9 +-
 .../wp00}/DATA_DISPOSITION.md                      |  18 +--
 .../wp00}/DECISIONS_AND_RISKS.md                   |  38 +++---
 .../wp00}/IMPLEMENTATION_PLAN.md                   | 151 ++++++++++++---------
 .../LST_EVIDENCE.md => dev/null}                   | 105 --------------
 .../wp00/NATIVE_PEDAGOGY.md                        |  94 +++++++++++++
 .../wp00}/PERMISSIONS.md                           |  20 ++-
 .../wp00}/TARGET_DOMAIN.md                         | 110 +++++++--------
 .../wp00}/TARGET_ERD.md                            |  52 +++----
 .../wp00/WP00_AM01_CHANGELOG.md                    | 107 +++++++++++++++
 11 files changed, 427 insertions(+), 293 deletions(-)
```
<!-- DIFFSTAT_END -->

## 7. Handoff and remaining gates

**WP01 may proceed based on the independent Computorium architecture**, subject only to its existing name/repository/prefix, single-role/permission/bootstrap and actual Holon Auth/provisioning contract gates. Recommended defaults and actual source gaps remain in DECISIONS_AND_RISKS. Native outcome/tagging/report UX is a later product decision; no pedagogical service contract is an unresolved blocker. Shared Worker onboarding and isolated Judge infrastructure retain their separate later gates. Retention and production cutover remain explicitly approved later operations.

This amendment is complete after the recorded validators pass and stops at documentation. WP01 is not started automatically.
