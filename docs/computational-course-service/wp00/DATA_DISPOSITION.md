# WP00 — Legacy data disposition and cutover design

**Status:** Proposed disposition, no extraction/migration/deletion performed
**Classification:** Internal – Vanguard Center · **Date:** 25 November 2026

**WP00-AM01:** LST-inspired native features, no LST integration or compatibility target. All 28 model disposition categories below remain unchanged; no native outcome history is manufactured from legacy grades.

No production database or upload contents were read. Counts below refer to models, not populated rows. Source behaviors and deletion risks are traced in [AS_IS_INVENTORY.md](AS_IS_INVENTORY.md). A schema redesign requires neither legacy route compatibility nor silent destruction of academic records. Archive is an intentional retention choice, not a lower-quality import into fabricated course scopes.

## 1. Per-model disposition (all 28)

Each row chooses one required disposition category. “Migrate into new schema” is conditional on validated identity, offering and content attribution; unresolved rows go into restricted quarantine/archive, never an arbitrary default course. The complete source snapshot remains read-only for reconciliation until an approved retention policy permits its disposal.

| Legacy model | Chosen disposition | Target mapping / validation requirement |
| --- | --- | --- |
| User | **migrate into new schema** | Principal identity crosswalk and one approved effective ServiceMembership role, with separately approved TeachingAssignment/CurriculumAuthorGrant. Central Auth ID obtained through approved lookup, not copied local PK. Password hashes, first-login flags and legacy role powers do not migrate into authentication. |
| Student | **migrate into new schema** | Same Principal namespace as staff, plus explicitly attributed Enrollment/EnrollmentPeriod. A person present in both tables resolves through reviewed central ID, never two target persons. Warning/flag fields remain restricted historical archive. |
| StudentGroup | **migrate into new schema** | StudyGroup after offering/section attribution. Global group names are not enough to infer course or institutional Cohort. |
| StudentGroupMembership | **migrate into new schema** | GroupMembership linked to valid Enrollment in that offering. Unknown historical join dates remain documented unknown; do not invent a term-long valid interval. |
| StudentGroupReviewer | **migrate into new schema** | Proposed MentorAssignment, only after central ID, group scope and current approval. Old reviewer presence is not automatic authorization in the new service. |
| StudentPrivateNote | **retain as read-only historical archive** | Sensitive staff-authored historical note with source author/student crosswalk and restricted review entitlement. No default import into outcome performance or public feedback. Future import needs a scoped note model and owner approval. |
| Form | **retain as read-only historical archive** | Survey schema/close timestamp and form identity retained with responses. Reviewed relevant concept questions may be manually authored as new AssessmentVersions with provenance; that is a transformation, not automatic schema migration. |
| FormResponse | **retain as read-only historical archive** | Preserve every response and student/time linkage; sensitive survey fields minimized in sanitized rehearsals. No manufactured grades or native outcome performance. |
| Exam | **migrate into new schema** | AssessmentDefinition + extraction-snapshot AssessmentVersion/QuestionVersions/TaskParts + TestSuiteVersion; attributed AssessmentRelease. Access password hash does not become a service credential. Original authoring version at each old submission may be unknowable. |
| ExamSubmission | **migrate into new schema** | Available current row becomes a historical AssessmentAttempt/AttemptResponses with imported Evaluation/provenance only when question association can be validated. Preserve raw snapshot and gaps. Do not reconstruct overwritten attempts from ALLOW_MULTI_ATTEMPTS. |
| Project | **migrate into new schema** | Project/ProjectVersion + CourseContentVersion membership + attributed ProjectRelease. Legacy collection is a hint for human mapping, not an authoritative offering identifier. Points become an approved gradebook column/rule, not title identity. |
| ProjectDeadlineOverride | **migrate into new schema** | Scoped ProjectRecipient override or child release Accommodation, preserving actor/timestamp where known; original effective policy unknowns recorded. |
| ProjectTask | **migrate into new schema** | ProjectTask with a snapshot AssessmentVersion or InstructionalResource. Publish new immutable versions only after grammar/private-test validation; archive legacy tutorial auto-accept semantics. |
| ProjectTaskSubmission | **migrate into new schema** | Current-state crosswalk to child release/recipient, available draft or latest historical attempt; do not duplicate a snapshot already present in ProjectTaskAttempt. Preserve status/raw answers and files. |
| ProjectTaskAttempt | **migrate into new schema** | Independent historical AssessmentAttempts and response/evaluation snapshots; review metadata becomes provenance/ReviewDecision. Deduplicate by source submission/attempt pair; legacy attempt status/notes were mutable, so do not claim cryptographic immutability. |
| ProjectDependency | **migrate into new schema** | ProjectVersion prerequisites then explicit same-offering ProjectReleasePrerequisite. Quarantine self/cyclic/missing/cross-offering edges; do not silently remove them to make publication pass. |
| ProjectGroupAssignment | **migrate into new schema** | AudienceTarget plus recipient snapshot after explicit enrollment attribution. Resolve contradictory applies_to_all/group choices and duplicates; no blanket visibility from missing groups. |
| StudentStats | **retain as read-only historical archive** | Legacy global aggregate participation counters, with no invented section/session breakdown. New counters derive from scoped ClassroomParticipation. |
| Intervention | **retain as read-only historical archive** | Preserve picked/running/completed/skipped history and free-text section; optional later manual Session association only if corroborated. Do not assume all interventions belong to one course. |
| StudentLogSession | **retain as read-only historical archive** | Restricted historical telemetry with documented uncertainty; no offering reconstruction from time alone, no import as attention/mastery. |
| AttendanceSheet | **retain as read-only historical archive** | Preserve date/title/group/name snapshot and creator. Candidate Session import is deferred until section/offering/session attribution is approved. |
| AttendanceEntry | **retain as read-only historical archive** | Keep paired sheet/student/status/notes with source key. Later import must reconcile historical enrollment and corrections; do not detach entries from sheets. |
| Announcement | **retain as read-only historical archive** | Preserve message/author/target snapshot. Re-publishing to new offerings requires an explicit new scoped announcement, not replay of old delivery. |
| AnnouncementDelivery | **retain as read-only historical archive** | Preserve recipient/read status under original announcement; no outbound notification replay and no new unread badge by default. |
| BlogPost | **retain as read-only historical archive** | Preserve post publication and author, linked comments. Relevant instructional text may be curated into native versioned InstructionalResource material with attribution and sanitization. |
| BlogComment | **retain as read-only historical archive** | Preserve staff/student attribution limitations, ordering and post linkage. No automatic public rehosting or fabricated outcome-performance claim. |
| Grade | **migrate into new schema** | Offering Gradebook/Column/Entry with historical source ID and score provenance; explicit reconciliation of title-derived awards and duplicates. Unattributed grades remain archive. Historical score does not imply a Judge receipt, criterion pass or outcome performance. |
| Leaderboard | **retain as read-only historical archive** | Preserve definition/metric/params/publication state; rankings can be recomputed only as historical legacy views with caveats, not cross-course new-service results. |

No data group is currently approved for **discard by explicit approved policy**. That category requires a named owner decision, precise fields/range, retention authority, validation of academic dependencies and recorded approval before a later WP executes it. Examples to propose for that review are expired browser drafts, redundant preview caches and unnecessary raw telemetry; absence of approval means retain/quarantine, not delete.

## 2. Non-ORM records and infrastructure

| Data group | Chosen disposition | Handling |
| --- | --- | --- |
| Task uploads, instructor resources and plot PNGs | **migrate into new schema** | Artifact records and private object storage, immutable checksums, owner and source-answer references. Archive unattached/orphaned files pending decision. Preserve files referenced by older attempts even if latest metadata differs. |
| Private tests, questions, grading/run JSON | **migrate into new schema** | Versioned reviewed content/evaluation snapshots, private marking channel, parser/type validation. Untrusted browser logs remain explicitly unverified. Never reinterpret old “passed” logs as a verified JudgeExecutionReceipt. |
| Legacy session cookies, access grants and cookie-held drafts | **retain as read-only historical archive** if an authorized capture exists | No session compatibility or credential import. Capture available saved academic drafts before cutover; server cannot enumerate browser-only cookies. Explain that unpersisted local work may be unavailable; give learners a planned save/export window. Do not collect passwords or cookies into reports. |
| Browser IndexedDB plot previews | **retain as read-only historical archive** if voluntarily exported and associated | They are device-local, may be stale, and cannot be centrally extracted by reading SQLite. Ask learners to persist/export meaningful work during later cutover preparation; do not fabricate an artifact when unavailable. |
| Source code, schema.js, Procfile/render config and seeding/migration scripts | **no meaningful data to migrate** as academic rows | Retain Git/source provenance and configuration references separately; do not run legacy startup patches against archive merely to match ORM expectations. |
| Legacy application secrets/password hashes and session-signing keys | **retain as read-only historical archive** only in restricted sealed source backup while required | Excluded from new service imports, sanitized fixtures, reports and operational logs. Eventual disposal is a separate approved secrets/backup retention decision. |
| Ad-hoc grade/task exports | **retain as read-only historical archive** until reconciled | Treat as secondary evidence, not complete extraction. Grade export defaults to 200 rows without filters; metadata-only project exports omit binary resources. |

## 3. Extraction and validation strategy for a later WP

1. **Authorize and identify a source snapshot.** Record operator, environment, maintenance window, snapshot ID, source schema/version, database file integrity and source file fingerprints. Use a consistent SQLite backup mechanism plus a coordinated upload snapshot; copying a live DB file without its WAL/transaction context is insufficient. Keep the original sealed and read-only. WP00 performs none of these operations.
2. **Inspect actual schema before ORM assumptions.** Use read-only extraction against a restored copy. Inventory sqlite_master/PRAGMA metadata, tables/columns, indexes and FK configuration; compare against all 28 models and ad-hoc patches. Do not import `app.py`, because import creates/patches tables. Record extra/missing tables/columns explicitly.
3. **Create restricted crosswalks.** `(source_kind,source_pk) -> central_auth_id`, offering/section attribution, authored version mapping and destination ID. Verify against an approved Auth API/internal identity process; no Auth DB reads, name-only automatic merges, hash copying or new-account creation from an unreviewed legacy email. Course owner signs attribution rules. Unknown identities/offerings remain quarantine.
4. **Extract all academic rows and dependencies.** Traverse full tables with stable ordering/chunks, not web pagination or the 200-row grade export. Preserve null student/name snapshots, all attempts, parent-child keys and JSON raw bytes alongside parsed values. Record missing time/version information as unknown. Capture source timezone assumptions; use explicit conversion rules, not host timezone.
5. **Manifest every file.** Record relative source path, safe resolved location, existence, size, SHA-256, media/type result, all referencing source rows and intended Artifact owner. Reject traversal/symlinks outside approved root; quarantine missing/orphan/oversized/unreadable/inconsistent metadata. Scan/quarantine uploads before serving them; an extension alone does not establish safety.
6. **Transform with provenance.** Stable target IDs/idempotent source keys prevent repeated import duplication. Freeze legacy authored snapshots at extraction; label them `legacy_definition_at_extraction` when their historical validity cannot be established. Preserve assessment score and raw grading provenance without pretending it was evaluated with a known immutable historical suite. New releases never silently auto-award based on imported global grades.
7. **Reconcile before switching traffic.** Produce aggregate totals and an exceptions report without PII. Obtain owner review of disputed grades, failed file references and historical gaps. Failed validation aborts publication/cutover but keeps extract/quarantine for diagnosis.

Required reconciliation equations, per model and attributed offering:

```text
source rows = imported source rows + archived-only rows + quarantined rows
source relationships = accepted target links + archived links + quarantined links
source referenced files = verified migrated references + retained archive references + missing/quarantined references
source grades = preserved mapped grades + archived/unattributed grades + disputed grades
```

Count **source rows** separately from target entity expansion (one exam may produce many question versions) and intentional deduplication (a current submission and matching latest attempt must not become two attempts). Report source/target cardinalities, score/max totals by offering and assignment source, distinct learners, null/unknown identities, duplicate grade labels, attempt counts/numbers, orphaned references and artifact digests. Source checksums are reconciliation evidence; encrypted archive access remains restricted.

## 4. PII, retention and archive access

No student names/emails/source code/IP history go into public documentation or routine logs. Sanitized rehearsal fixtures use stable synthetic identity IDs and rewritten free text/filenames/notes; code can contain identifying comments or secrets and needs review too. Ordinary graders cannot browse a global archive. Archive access is purpose-bound, scoped, read-only, audited and time-limited, with a documented retrieval procedure for academic appeals.

Academic retention duration, privacy-request handling, telemetry lifetime and binary artifact retention need Vanguard/course-owner approval; there is no guessed institutional duration in this package. Until approved, no automated deletion is scheduled. Imported live records use central IDs and only necessary profile fields. Later native performance-report exports obey the same course/enrollment permissions, minimization and retention rules as grade exports; there is no external evidence feed or receiver. Erasure, when authorized, must account for backups, file references, appeal holds and durable tombstones/audit requirements.

## 5. Rehearsal, cutover and rollback

First rehearse entirely on **synthetic data**: a person in two courses, two terms of one course, two sections, an overwritten exam attempt, retained project attempts, changed question content, ambiguous global grade titles, withdrawn users, duplicate memberships, missing files, orphaned files, old warning JSON and invalid numeric/JSON values. Then, only with authorization, run a sanitized or production-like restored snapshot rehearsal. Compare manifests and repeat the same import to prove idempotency and no archive mutation. Verify target authorization separately from row-count equality.

Before production cutover, agree a short legacy write-freeze/save window, a consistent final snapshot and delta/reconciliation plan, operational owners, restore targets and explicit go/no-go criteria. Do not create dual writes until a separate tested conflict-resolution design exists. Keep the legacy application/source snapshot available read-only for appeals. New-service historical access does not mint old sessions or recreate passwords.

Rollback restores routing to the preserved legacy system only after reviewing writes made in the new service. A new target database/image rollback does not automatically undo accepted new academic work; export/reconcile those writes first and preserve them. Do not drop target/source databases, clear queues, reset volumes or delete artifacts to make rehearsal succeed. Judge jobs and outboxes must be drained/reconciled by identity so retries cannot duplicate evaluations/grades. Cutover approval is outside WP00; this document makes the later action reviewable.
