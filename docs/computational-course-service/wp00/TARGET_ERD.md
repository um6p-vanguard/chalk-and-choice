# WP00 — Target ERD

**Status:** Proposed logical design · **Classification:** Internal – Vanguard Center
**Date:** 25 November 2026

**WP00-AM01:** LST-inspired native features, no LST integration or compatibility target.

Field types, constraints, lifecycles and the shared scoping conventions are authoritative in [TARGET_DOMAIN.md](TARGET_DOMAIN.md). Later native outcome choices are explained in [NATIVE_PEDAGOGY.md](NATIVE_PEDAGOGY.md). The diagrams are separated for readability; identically named entities are the same table. UUIDs identify local domain records; central identities use immutable positive bigint IDs. These are not the legacy schema or deployed integrations. WP01 needs no outcome tables.

## Academic scope and authorization

```mermaid
erDiagram
    Principal ||--o| ServiceMembership : has_one_effective_role
    Principal ||--o{ CourseAdministration : administers
    Course ||--o{ CourseAdministration : authorizes
    Course ||--o{ CourseOffering : delivered_as
    CourseOffering ||--o{ Section : partitions
    Principal ||--o{ Enrollment : enrolls
    CourseOffering ||--o{ Enrollment : admits
    Enrollment ||--o{ EnrollmentPeriod : records
    Section o|--o{ EnrollmentPeriod : assigns
    Principal ||--o{ TeachingAssignment : teaches
    CourseOffering ||--o{ TeachingAssignment : scopes
    Section o|--o{ TeachingAssignment : narrows
    Cohort ||--o{ CohortMembership : contains
    Principal ||--o{ CohortMembership : joins
    CourseOffering ||--o{ StudyGroup : owns
    Section o|--o{ StudyGroup : narrows
    StudyGroup ||--o{ GroupMembership : contains
    Enrollment ||--o{ GroupMembership : joins
    Principal ||--o{ MentorAssignment : mentors
    StudyGroup ||--o{ MentorAssignment : authorizes
    CourseOffering ||--o{ LearnerSet : owns
    Cohort o|--o{ LearnerSet : sourced_from
    LearnerSet ||--o{ LearnerSetMember : contains
    Enrollment ||--o{ LearnerSetMember : selects
    CourseOffering ||--o{ Audience : owns
    Audience ||--|{ AudienceTarget : selects
    Section o|--o{ AudienceTarget : targets
    StudyGroup o|--o{ AudienceTarget : targets
    LearnerSet o|--o{ AudienceTarget : targets
```

One learner can have any number of enrollments, but only one per offering. `CourseOffering(course, year, term, delivery_key)` and `Section(offering, code)` are unique. Enrollment periods preserve section changes. Cohort membership does not imply an enrollment. Audience targets use a relational exactly-one selector; whole-offering is an explicit alternative. Snapshot recipients and current access checks are both required.

## Content publication, assessment delivery and results

```mermaid
erDiagram
    Curriculum ||--o{ CurriculumAuthorGrant : authorizes
    Principal ||--o{ CurriculumAuthorGrant : authors
    Course ||--o{ CourseCurriculum : approves
    Curriculum ||--o{ CourseCurriculum : reused_by
    Curriculum ||--o{ CourseContentVersion : versions
    Course ||--o{ CourseContentVersion : owns_composition
    CourseContentVersion ||--o{ OfferingContentBinding : released_into
    CourseOffering ||--o{ OfferingContentBinding : binds
    Curriculum ||--o{ AssessmentDefinition : contains
    AssessmentDefinition ||--o{ AssessmentVersion : versions
    CourseContentVersion ||--o{ ContentAssessment : pins
    AssessmentVersion ||--o{ ContentAssessment : included
    AssessmentVersion ||--o{ TaskPart : composes
    QuestionVersion ||--o{ TaskPart : reused_by
    Curriculum ||--o{ QuestionVersion : owns
    CourseContentVersion ||--o{ ContentResource : pins
    InstructionalResource ||--o{ ContentResource : included
    OfferingContentBinding ||--o{ AssessmentRelease : authorizes
    AssessmentVersion ||--o{ AssessmentRelease : assigned_as
    Audience ||--o{ AssessmentRelease : selects
    AssessmentRelease ||--o{ ReleaseRevision : records
    AssessmentRelease ||--o{ ReleaseRecipient : assigns
    Enrollment ||--o{ ReleaseRecipient : receives
    ReleaseRecipient ||--o{ Accommodation : adjusts
    ReleaseRecipient ||--o{ AssessmentAttempt : attempts
    AssessmentAttempt ||--o{ AttemptResponse : captures
    TaskPart ||--o{ AttemptResponse : answers
    AssessmentAttempt ||--o{ Evaluation : evaluated_by
    Evaluation ||--o{ EvaluationPart : scores
    AttemptResponse ||--o{ EvaluationPart : observed
    EvaluationPart ||--o{ ReviewDecision : reviewed_by
    Principal ||--o{ ReviewDecision : decides
    CourseOffering ||--|| Gradebook : owns
    Gradebook ||--o{ GradebookColumn : contains
    AssessmentRelease o|--o{ GradebookColumn : supplies
    GradebookColumn ||--o{ GradeEntry : records
    Enrollment ||--o{ GradeEntry : receives
    GradeEntry ||--o{ GradeAdjustment : corrects
```

`AssessmentVersion(definition,number)`, `TaskPart(assessment_version,part_key)` and `ReleaseRecipient(release,enrollment)` are unique. `AssessmentAttempt(recipient,number)` is independently numbered per release/student; a separate unique idempotency key prevents duplicate starts. An attempt also pins its release's course-owned content version. Question/assessment reuse shares authored content only, never course-specific outcome mappings, responses or grade rows. GradebookColumn has exactly one assessment/project source or explicit manual mode. GradeEntry is unique per column/enrollment and cites immutable provenance.

## Project versioning and delivery

```mermaid
erDiagram
    Curriculum ||--o{ Project : owns
    Project ||--o{ ProjectVersion : versions
    CourseContentVersion ||--o{ ContentProject : pins
    ProjectVersion ||--o{ ContentProject : included
    ProjectVersion ||--o{ ProjectTask : contains
    AssessmentVersion o|--o{ ProjectTask : assesses
    InstructionalResource o|--o{ ProjectTask : instructs
    ProjectTask ||--o{ ProjectTaskDependency : requires
    ProjectTask ||--o{ ProjectTaskDependency : prerequisite
    ProjectVersion ||--o{ ProjectDependency : requires
    ProjectVersion ||--o{ ProjectDependency : prerequisite
    ProjectVersion ||--o{ ProjectRelease : assigned_as
    OfferingContentBinding ||--o{ ProjectRelease : authorizes
    Audience ||--o{ ProjectRelease : selects
    ProjectRelease ||--o{ ProjectReleasePrerequisite : requires
    ProjectRelease ||--o{ ProjectReleasePrerequisite : prerequisite
    ProjectRelease ||--o{ ProjectRecipient : assigns
    Enrollment ||--o{ ProjectRecipient : receives
    ProjectRelease ||--o{ ProjectTaskDelivery : distributes
    ProjectTask ||--o{ ProjectTaskDelivery : delivers
    AssessmentRelease o|--o{ ProjectTaskDelivery : assessment_delivery
    ProjectRecipient ||--o{ InstructionAcknowledgement : acknowledges
    ProjectTask ||--o{ InstructionAcknowledgement : instruction
    ProjectRecipient ||--o{ ProjectSubmission : submits
    ProjectSubmission ||--o{ ProjectSubmissionTask : snapshots
    ProjectTask ||--o{ ProjectSubmissionTask : contains
    AssessmentAttempt o|--o{ ProjectSubmissionTask : pins
    InstructionAcknowledgement o|--o{ ProjectSubmissionTask : pins
    ProjectRelease o|--o{ GradebookColumn : supplies
```

Project dependencies are different from pedagogical prerequisites. Publish resolves definition prerequisites to explicit same-offering releases; cycles or missing releases block publication. ProjectTask references exactly one assessment version or instructional resource according to kind. Aggregate submissions pin exact attempts/acknowledgements. No global `project_id + user_id` completion state is reused across offerings.

## Classroom records, artifacts and judge ownership

```mermaid
erDiagram
    CourseOffering ||--o{ Session : schedules
    Section ||--o{ Session : meets
    Session ||--o{ Attendance : records
    Enrollment ||--o{ Attendance : attends
    Session ||--o{ ClassroomParticipation : records
    Enrollment ||--o{ ClassroomParticipation : participates
    CourseOffering ||--o{ ActivityEvent : owns
    Enrollment ||--o{ ActivityEvent : generates
    FormDefinitionVersion ||--o{ FormRelease : released_as
    Audience ||--o{ FormRelease : selects
    FormRelease ||--o{ FormRecipient : assigns
    Enrollment ||--o{ FormRecipient : receives
    FormRecipient ||--o{ FormResponse : submits
    CourseOffering ||--o{ Announcement : owns
    Audience ||--o{ Announcement : selects
    Announcement ||--o{ AnnouncementDelivery : delivers
    Enrollment ||--o{ AnnouncementDelivery : receives
    Curriculum o|--o{ Artifact : owns_content
    CourseOffering o|--o{ Artifact : owns_delivery
    Enrollment o|--o{ Artifact : owns_response
    Artifact o|--o{ AttemptResponse : stores
    Artifact ||--o{ TestSuiteVersion : stores_private_tests
    TestSuiteVersion o|--o{ QuestionVersion : evaluates
    EvaluationPart ||--o{ JudgeJob : requests
    JudgeJob ||--o| JudgeExecutionReceipt : verifies
    JudgeExecutionReceipt o|--o{ EvaluationPart : substantiates
    Artifact ||--o{ JudgeExecutionReceipt : stores_signed_result
```

Artifact has exactly one curriculum or offering root. All academic delivery edges require matching offering IDs, including nested upload and evaluation references. Judge receipt and shared Holon task receipt are separate: one proves a verified isolated execution result, the other proves an owner handler's committed processing.

## Native outcomes and criterion reporting — later authoring/feedback WPs

```mermaid
erDiagram
    Course ||--o{ CourseContentVersion : owns_composition
    CourseContentVersion ||--o{ LearningOutcome : defines
    CourseContentVersion ||--o{ OutcomeMapping : versions_mapping
    LearningOutcome ||--o{ OutcomeMapping : tagged_by
    TaskPart ||--o{ OutcomeMapping : criterion_or_part
    AssessmentAttempt }o--|| CourseContentVersion : pins_local_context
    Enrollment ||--o{ AssessmentAttempt : owns
    AssessmentAttempt ||--o{ AttemptResponse : freezes
    TaskPart ||--o{ AttemptResponse : answers
    AssessmentAttempt ||--o{ Evaluation : evaluates
    Evaluation ||--o{ EvaluationPart : scores_criteria
    AttemptResponse ||--o{ EvaluationPart : observed_results
    EvaluationPart ||--o{ ReviewDecision : corrects_criterion_or_part
```

Only LearningOutcome and OutcomeMapping are new native authoring tables. Criterion keys live in the existing immutable TaskPart.rubric; results live in EvaluationPart.criterion_results, and a ReviewDecision may specify a criterion key. OutcomeMapping is unique by content version, task part, criterion key and outcome; outcome and mapping share one course-owned composition. Its TaskPart must be included in that composition. The content version freezes mappings, so no separate mapping-version table is required.

Observed-performance reports are scoped queries over these existing records, not an additional entity in the diagram. No observation table or concept-prerequisite relation is required. Reusing the same question/assessment version in another course requires that course's own composition and explicitly selected local mappings; there is no mapping copied implicitly through the question. Project/task dependencies above provide native progression without a knowledge-space graph.
