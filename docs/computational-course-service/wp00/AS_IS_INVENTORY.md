# WP00 — As-is source inventory

**Project:** Computorium (provisional) · **Classification:** Internal – Vanguard Center
**Date:** 25 November 2026 · **Method:** Static source/AST inspection, no application import, database access or production verification

## 1. Evidence and completeness

The actual legacy repository is `/home/jalal/Documents/chalkndchoice`. [models.py](../../../models.py) defines **28 runtime ORM models**. [app.py](../../../app.py) defines **107 explicitly decorated route handlers**, one route decorator each, plus Flask's framework-provided static-file route (not counted in 107). Counts agree with [ARCHITECTURE.md](../../../ARCHITECTURE.md). GET routes may also receive framework-generated HEAD/OPTIONS handling; this catalog lists declared methods only. There are 55 HTML templates. [schema.js](../../../schema.js) is DBML-style alternative design material and is not imported as the implemented ORM schema.

Inputs inspected: `app.py`, `models.py`, `static/exams.js`, `templates/base.html`, `exams_take.html`, `form_render.html`, project/review/grade/import views, `manage.py`, `requirements.txt`, `Procfile`, `render.yaml`, and `scripts/migrate_add_logtime_sessions.py`. No credentials, student records, database contents, uploaded submissions or production services were read. Filesystem presence does not establish data population or production deployment.

| Source root | Verified scope | Unknowns |
| --- | --- | --- |
| Legacy repository above | Flask/SQLAlchemy application, bundled SurveyJS, browser Pyodide, local upload tree, Waitress/Render configuration. | Actual production data volume, installed schema, configurations and traffic. |
| `/home/jalal/Documents/SASE_INTRA/SASE_INTRA` (Git root `/home/jalal/Documents/SASE_INTRA`, HEAD `65efc4b`) | Auth session producer, Asterion legacy consumer, root Compose/OpenShift routes, LST identity scaffold. | Checkout predates supplied v2 policy patterns. No `holon-worker/` or current Auth service-management implementation found in inspected roots. |
| `/home/jalal/Documents/lst` (HEAD `546c36b`) | Standalone LST models, publication services, OR-of-AND prerequisites, resources, instances and YAML export. | Authoritative Holon publisher deployment and versioned cross-service feed. |
| [HOLON_SERVICE_INTEGRATION_POLICY.md](../../../HOLON_SERVICE_INTEGRATION_POLICY.md) | User-supplied **v2.0, 23 Oct 2026**, inspected as the normative design requirement. | Referenced current registry/adapter/provisioning implementations are not in the mounted older checkout. Examples are not proof of deployment. |

The platform checkout's policy identifies itself as v1.0. The root v2 file was supplied during this audit and supersedes that older document for the proposed design. Current-policy claims about shared workers, central `User`/`SuperUser`, separated Redis instances and provisioning are **policy evidence**, not independently verified runtime facts. See [DECISIONS_AND_RISKS.md](DECISIONS_AND_RISKS.md).

### Source fingerprints

SHA-256 fingerprints identify inspected content independently of Git dates or uncommitted files:

- `app.py`: `2ed972861cad73d59cc4876e0e14463b0bc79c6f47f515b7dfc4a2063125f55f`.
- `models.py`: `7faf02118b765ae46d7771e8051c306db148b4505a9b226e082601052c422b2d`.
- `static/exams.js`: `6e0a8a7161945f3d560c8dd25f1a7b9a9b692907db04a846642983a92288cebd`.
- `/home/jalal/Documents/SASE_INTRA/SASE_INTRA/HOLON_SERVICE_INTEGRATION_POLICY.md`: `8d523020e0121a1ef88f55e156c922eb4ced6491e6f6aa1441cb23eea22adcf7`.
- `/home/jalal/Documents/lst/backend/knowledge/yaml_export.py`: `a1191782f8f7ab5d22617a20b1b04d401f99109470c4c779c6d31001a7fdd1eb`.
- `HOLON_SERVICE_INTEGRATION_POLICY.md` (v2): `94b2dc051a74e893fb0b4256e74ba3e7c623f8dd5a9a84fed2728cbcbc435600`.

## 2. Runtime model catalog

Every declared column is reproduced below to make types, defaults, nullability, indexes, JSON fields, unique keys and FK deletion clauses reviewable. `JSONText` serializes Python values into SQL TEXT, not native JSONB. SQLAlchemy's implicit defaults apply when an option is absent; an omitted `ondelete` declares no database deletion action. Relationships include ORM cascade/backref configuration separately from FK actions. SQLite FK enforcement was not verified and cannot be assumed from an `ondelete` declaration. There is **no model-level authorization**: the listed entry points/decorators/helpers enforce access, and direct scripts/ORM calls bypass them.

Direct-use symbols are statically identified references in top-level `app.py` functions, not a complete transitive call graph. Route rows below also list direct model references; workflows explain indirect writes and scope. `manage.py` separately accesses Student/User for seed/upsert/password reset. All 28 model names appear exactly once as catalog headings.

### Identity, grouping and notes

#### `User`

Source: [models.py:22](../../../models.py#L22). Staff identity/passwords and role. Generic require_user() admits any staff role; _is_staff includes instructor/admin/mentor/staff. User roles have no course root.

| Field | Exact SQLAlchemy declaration |
| --- | --- |
| `id` | `db.Column(db.Integer, primary_key=True)` |
| `email` | `db.Column(db.String(255), unique=True, index=True, nullable=False)` |
| `name` | `db.Column(db.String(120), nullable=False)` |
| `role` | `db.Column(db.String(32), nullable=False, default='instructor')` |
| `password_hash` | `db.Column(db.String(255), nullable=False)` |
| `created_at` | `db.Column(db.DateTime, default=datetime.utcnow, nullable=False)` |
| `first_login` | `db.Column(db.Boolean, nullable=False, default=True)` |
| `last_login` | `db.Column(db.DateTime, nullable=True)` |

Constraints: no additional table-level constraints declared.

Relationships/deletion paths: no explicit relationship declared on this class; incoming/backref relationships may exist.

Direct app usage: `current_user`, `login`, `password_new`, `blog_add_comment`, `groups_list`.
Incoming FK deletion actions: `StudentGroupReviewer.user_id` -> `users.id` (CASCADE); `StudentPrivateNote.author_user_id` -> `users.id` (SET NULL); `AttendanceSheet.created_by_user_id` -> `users.id` (SET NULL); `Announcement.created_by_user_id` -> `users.id` (SET NULL); `Form.creator_user_id` -> `users.id` (SET NULL); `Exam.creator_user_id` -> `users.id` (SET NULL); `ProjectDeadlineOverride.created_by_user_id` -> `users.id` (SET NULL); `BlogPost.author_id` -> `users.id` (CASCADE); `BlogComment.author_id` -> `users.id` (CASCADE); `ProjectTaskAttempt.reviewed_by_user_id` -> `users.id` (SET NULL) ORM cascades/backrefs above may add deletion behavior independently.


#### `Student`

Source: [models.py:36](../../../models.py#L36). Student identity/passwords, activity and JSON warning history. require_student() or handler-level current_student checks protect own workflows; warnings/review views apply mentor helpers selectively. No course enrollment entity.

| Field | Exact SQLAlchemy declaration |
| --- | --- |
| `id` | `db.Column(db.Integer, primary_key=True)` |
| `name` | `db.Column(db.String(120), nullable=False)` |
| `email` | `db.Column(db.String(255), unique=True, index=True, nullable=False)` |
| `password_hash` | `db.Column(db.String(255), nullable=False, default='')` |
| `created_at` | `db.Column(db.DateTime, default=datetime.utcnow, nullable=False)` |
| `first_login` | `db.Column(db.Boolean, nullable=False, default=True)` |
| `last_login` | `db.Column(db.DateTime, nullable=True)` |
| `last_seen_at` | `db.Column(db.DateTime, nullable=True)` |
| `warnings_json` | `db.Column(JSONText, nullable=True, default=list)` |
| `is_flagged` | `db.Column(db.Boolean, nullable=False, default=False)` |
| `flag_notes` | `db.Column(db.Text, nullable=True)` |

Constraints: no additional table-level constraints declared.

Relationships/deletion paths: no explicit relationship declared on this class; incoming/backref relationships may exist.

Direct app usage: `_grades_query`, `_detect_code_similarity`, `current_student`, `try_restore_student_from_cookie`, `login`, `password_new`, `_eligible_students`, `students_online`, `spotlight_candidates`, `_find_student_by_email`, `_find_student_by_name`, `_apply_review_scope_to_student_query`, `_leaderboard_students`, `groups_list`, `announcements_admin`, `projects_show`, `projects_recalculate_points`, `projects_add_deadline_override`, `project_reset_student_progress`, `projects_submission_task_validate`, `projects_submission_task_need_rework`, `projects_submission_task_reset`, `projects_student_submissions`, `projects_submission_task_detail`, `projects_reviews`, `admin_review_dashboard`, `student_private_notes`, `student_private_note_delete`, `warnings_list`, `warnings_student_detail`, `warnings_flag_student`, `warnings_unflag_student`, `warnings_add_manual`, `warnings_clear_all`.
Incoming FK deletion actions: `StudentGroupMembership.student_id` -> `students.id` (CASCADE); `StudentPrivateNote.student_id` -> `students.id` (CASCADE); `AttendanceEntry.student_id` -> `students.id` (SET NULL); `AnnouncementDelivery.student_id` -> `students.id` (CASCADE); `FormResponse.student_id` -> `students.id` (SET NULL); `ExamSubmission.student_id` -> `students.id` (SET NULL); `StudentStats.student_id` -> `students.id` (CASCADE); `StudentLogSession.student_id` -> `students.id` (CASCADE); `Intervention.student_id` -> `students.id` (SET NULL); `Grade.student_id` -> `students.id` (CASCADE); `ProjectDeadlineOverride.student_id` -> `students.id` (CASCADE); `ProjectTaskSubmission.student_id` -> `students.id` (SET NULL) ORM cascades/backrefs above may add deletion behavior independently.


#### `StudentGroup`

Source: [models.py:60](../../../models.py#L60). Globally named groups; groups_list lets any require_user account create/delete and manage memberships/reviewers. No offering or section FK.

| Field | Exact SQLAlchemy declaration |
| --- | --- |
| `id` | `db.Column(db.Integer, primary_key=True)` |
| `name` | `db.Column(db.String(120), unique=True, nullable=False)` |
| `description` | `db.Column(db.Text, nullable=True)` |
| `created_at` | `db.Column(db.DateTime, default=datetime.utcnow, nullable=False)` |

Constraints: no additional table-level constraints declared.

Relationships/deletion paths: no explicit relationship declared on this class; incoming/backref relationships may exist.

Direct app usage: `groups_list`, `attendance_list`, `announcements_admin`, `attendance_new`, `leaderboards_admin`, `projects_show`, `projects_assign_group`, `mentor_dashboard`.
Incoming FK deletion actions: `StudentGroupMembership.group_id` -> `student_groups.id` (CASCADE); `StudentGroupReviewer.group_id` -> `student_groups.id` (CASCADE); `AttendanceSheet.group_id` -> `student_groups.id` (SET NULL); `Announcement.target_group_id` -> `student_groups.id` (SET NULL); `Leaderboard.group_id` -> `student_groups.id` (SET NULL); `ProjectGroupAssignment.group_id` -> `student_groups.id` (CASCADE) ORM cascades/backrefs above may add deletion behavior independently.


#### `StudentGroupMembership`

Source: [models.py:68](../../../models.py#L68). Student/group join used for visibility, announcement populations, attendance and mentor scope. Generic staff management can change that scope.

| Field | Exact SQLAlchemy declaration |
| --- | --- |
| `id` | `db.Column(db.Integer, primary_key=True)` |
| `student_id` | `db.Column(db.Integer, db.ForeignKey('students.id', ondelete='CASCADE'), nullable=False)` |
| `group_id` | `db.Column(db.Integer, db.ForeignKey('student_groups.id', ondelete='CASCADE'), nullable=False)` |
| `created_at` | `db.Column(db.DateTime, default=datetime.utcnow, nullable=False)` |

Constraints: `(UniqueConstraint('student_id', 'group_id', name='uq_student_group_membership'),)`

Relationships/deletion paths: `student = db.relationship('Student', backref=db.backref('group_memberships', cascade='all,delete-orphan'))`; `group = db.relationship('StudentGroup', backref=db.backref('memberships', cascade='all,delete-orphan'))`

Direct app usage: `_restricted_review_student_ids`, `_leaderboard_students`, `groups_list`, `announcements_admin`, `mentor_dashboard`, `admin_review_dashboard`.
Incoming FK deletion actions: no declared incoming foreign keys. ORM cascades/backrefs above may add deletion behavior independently.


#### `StudentGroupReviewer`

Source: [models.py:82](../../../models.py#L82). Staff/group join; _mentor_group_ids applies restriction only when role equals mentor. Reviewer creation accepts a User without requiring mentor role.

| Field | Exact SQLAlchemy declaration |
| --- | --- |
| `id` | `db.Column(db.Integer, primary_key=True)` |
| `user_id` | `db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False)` |
| `group_id` | `db.Column(db.Integer, db.ForeignKey('student_groups.id', ondelete='CASCADE'), nullable=False)` |
| `created_at` | `db.Column(db.DateTime, default=datetime.utcnow, nullable=False)` |

Constraints: `(UniqueConstraint('user_id', 'group_id', name='uq_group_reviewer'),)`

Relationships/deletion paths: `user = db.relationship('User', backref=db.backref('group_reviews', cascade='all,delete-orphan'))`; `group = db.relationship('StudentGroup', backref=db.backref('reviewers', cascade='all,delete-orphan'))`

Direct app usage: `groups_list`.
Incoming FK deletion actions: no declared incoming foreign keys. ORM cascades/backrefs above may add deletion behavior independently.


#### `StudentPrivateNote`

Source: [models.py:96](../../../models.py#L96). Staff-authored notes about a student. Review scope limits student access; mentors can delete only their own notes. ORM author backref cascades notes despite author FK SET NULL, so deletion behavior differs by path.

| Field | Exact SQLAlchemy declaration |
| --- | --- |
| `id` | `db.Column(db.Integer, primary_key=True)` |
| `student_id` | `db.Column(db.Integer, db.ForeignKey('students.id', ondelete='CASCADE'), nullable=False, index=True)` |
| `author_user_id` | `db.Column(db.Integer, db.ForeignKey('users.id', ondelete='SET NULL'), nullable=True, index=True)` |
| `body` | `db.Column(db.Text, nullable=False)` |
| `created_at` | `db.Column(db.DateTime, default=datetime.utcnow, nullable=False)` |
| `updated_at` | `db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)` |

Constraints: no additional table-level constraints declared.

Relationships/deletion paths: `student = db.relationship('Student', backref=db.backref('private_notes', cascade='all,delete-orphan', order_by='StudentPrivateNote.created_at.desc()'))`; `author = db.relationship('User', backref=db.backref('student_private_notes', cascade='all,delete-orphan'))`

Direct app usage: `mentor_dashboard`, `student_private_notes`, `student_private_note_delete`.
Incoming FK deletion actions: no declared incoming foreign keys. ORM cascades/backrefs above may add deletion behavior independently.


### Forms and exams

#### `Form`

Source: [models.py:183](../../../models.py#L183). SurveyJS schema and close timestamp. Derived read-only is_open conflicts with route assignments to is_open. Definitions/results guarded by generic staff decorator; render requires staff/student.

| Field | Exact SQLAlchemy declaration |
| --- | --- |
| `id` | `db.Column(db.Integer, primary_key=True)` |
| `code` | `db.Column(db.String(12), unique=True, index=True, nullable=False)` |
| `title` | `db.Column(db.String(255), nullable=False)` |
| `schema_json` | `db.Column(JSONText, nullable=False)` |
| `created_at` | `db.Column(db.DateTime, default=datetime.utcnow, nullable=False)` |
| `creator_user_id` | `db.Column(db.Integer, db.ForeignKey('users.id', ondelete='SET NULL'), index=True, nullable=True)` |
| `closes_at` | `db.Column(db.DateTime, nullable=True)` |

Constraints: no additional table-level constraints declared.

Relationships/deletion paths: `creator = db.relationship('User')`

Direct app usage: `forms_list`, `forms_new`, `form_render`, `forms_open`, `forms_close`, `form_submit`, `forms_qr_page`, `forms_qr_png`, `forms_results`.
Incoming FK deletion actions: `FormResponse.form_id` -> `forms.id` (CASCADE) ORM cascades/backrefs above may add deletion behavior independently.


#### `FormResponse`

Source: [models.py:199](../../../models.py#L199). Each student POST appends an identified response; repeat submissions retained. Handler checks student, availability and CSRF. Staff results are global by form code.

| Field | Exact SQLAlchemy declaration |
| --- | --- |
| `id` | `db.Column(db.Integer, primary_key=True)` |
| `form_id` | `db.Column(db.Integer, db.ForeignKey('forms.id', ondelete='CASCADE'), index=True, nullable=False)` |
| `student_id` | `db.Column(db.Integer, db.ForeignKey('students.id', ondelete='SET NULL'), index=True, nullable=True)` |
| `student_name` | `db.Column(db.String(120), nullable=True)` |
| `payload_json` | `db.Column(JSONText, nullable=False)` |
| `created_at` | `db.Column(db.DateTime, default=datetime.utcnow, nullable=False)` |

Constraints: no additional table-level constraints declared.

Relationships/deletion paths: `form = db.relationship('Form', backref=db.backref('responses', cascade='all,delete-orphan'))`; `student = db.relationship('Student')`

Direct app usage: `form_render`, `form_submit`.
Incoming FK deletion actions: no declared incoming foreign keys. ORM cascades/backrefs above may add deletion behavior independently.


#### `Exam`

Source: [models.py:211](../../../models.py#L211). Mutable definition, question/settings JSON, windows, duration and optional access password. Any require_user staff can manage and inspect; creator is not an ownership guard.

| Field | Exact SQLAlchemy declaration |
| --- | --- |
| `id` | `db.Column(db.Integer, primary_key=True)` |
| `code` | `db.Column(db.String(12), unique=True, index=True, nullable=False)` |
| `title` | `db.Column(db.String(255), nullable=False)` |
| `description` | `db.Column(db.Text, nullable=True)` |
| `instructions` | `db.Column(db.Text, nullable=True)` |
| `questions_json` | `db.Column(JSONText, nullable=False)` |
| `settings_json` | `db.Column(JSONText, nullable=True)` |
| `starts_at` | `db.Column(db.DateTime, nullable=True)` |
| `ends_at` | `db.Column(db.DateTime, nullable=True)` |
| `duration_minutes` | `db.Column(db.Integer, nullable=True)` |
| `is_open` | `db.Column(db.Boolean, default=True, nullable=False)` |
| `created_at` | `db.Column(db.DateTime, default=datetime.utcnow, nullable=False)` |
| `creator_user_id` | `db.Column(db.Integer, db.ForeignKey('users.id', ondelete='SET NULL'), index=True, nullable=True)` |
| `access_password_hash` | `db.Column(db.String(255), nullable=True)` |

Constraints: no additional table-level constraints declared.

Relationships/deletion paths: `creator = db.relationship('User')`

Direct app usage: `index`, `exams_list`, `exams_new`, `exams_show`, `exams_download_submission`, `exams_open`, `exams_close`, `exams_update_password`, `exam_take`, `exams_log_run`, `exams_run_code`.
Incoming FK deletion actions: `ExamSubmission.exam_id` -> `exams.id` (CASCADE) ORM cascades/backrefs above may add deletion behavior independently.


#### `ExamSubmission`

Source: [models.py:252](../../../models.py#L252). One row per exam/student, including current answers/run logs/grading. Learner paths bind current student; staff download/view uses generic require_user. Multi-attempt mode resets this row rather than preserving separate attempts.

| Field | Exact SQLAlchemy declaration |
| --- | --- |
| `id` | `db.Column(db.Integer, primary_key=True)` |
| `exam_id` | `db.Column(db.Integer, db.ForeignKey('exams.id', ondelete='CASCADE'), index=True, nullable=False)` |
| `student_id` | `db.Column(db.Integer, db.ForeignKey('students.id', ondelete='SET NULL'), index=True, nullable=True)` |
| `student_name` | `db.Column(db.String(120), nullable=True)` |
| `answers_json` | `db.Column(JSONText, nullable=False, default=dict)` |
| `run_logs` | `db.Column(JSONText, nullable=False, default=list)` |
| `status` | `db.Column(db.String(32), nullable=False, default='in_progress')` |
| `started_at` | `db.Column(db.DateTime, default=datetime.utcnow, nullable=False)` |
| `submitted_at` | `db.Column(db.DateTime, nullable=True)` |
| `last_activity_at` | `db.Column(db.DateTime, default=datetime.utcnow, nullable=False)` |
| `ip_address` | `db.Column(db.String(64), nullable=True)` |
| `score` | `db.Column(db.Float, default=0.0, nullable=False)` |
| `max_score` | `db.Column(db.Float, default=0.0, nullable=False)` |
| `grading_json` | `db.Column(JSONText, nullable=True)` |

Constraints: `(UniqueConstraint('exam_id', 'student_id', name='uq_exam_submission_student'),)`

Relationships/deletion paths: `exam = db.relationship('Exam', backref=db.backref('submissions', cascade='all,delete-orphan'))`; `student = db.relationship('Student')`

Direct app usage: `_detect_code_similarity`, `exams_show`, `exams_download_submission`, `exam_take`, `exams_log_run`, `exams_run_code`, `warnings_student_detail`.
Incoming FK deletion actions: no declared incoming foreign keys. ORM cascades/backrefs above may add deletion behavior independently.


### Projects and attempts

#### `Project`

Source: [models.py:319](../../../models.py#L319). Global project with collection label, points/cooldown/deadline. Collection is not a course/offering FK. Generic staff authoring; learner visibility/prerequisites through helpers.

| Field | Exact SQLAlchemy declaration |
| --- | --- |
| `id` | `db.Column(db.Integer, primary_key=True)` |
| `code` | `db.Column(db.String(12), unique=True, index=True, nullable=False)` |
| `title` | `db.Column(db.String(255), nullable=False)` |
| `collection` | `db.Column(db.String(64), nullable=False, default='comp101')` |
| `description` | `db.Column(db.Text, nullable=True)` |
| `instructions` | `db.Column(db.Text, nullable=True)` |
| `deadline_at` | `db.Column(db.DateTime, nullable=True)` |
| `required_task_count` | `db.Column(db.Integer, nullable=True)` |
| `is_active` | `db.Column(db.Boolean, nullable=False, default=True)` |
| `created_at` | `db.Column(db.DateTime, default=datetime.utcnow, nullable=False)` |
| `points` | `db.Column(db.Integer, nullable=False, default=0)` |
| `retry_cooldown_minutes` | `db.Column(db.Integer, nullable=False, default=0)` |

Constraints: no additional table-level constraints declared.

Relationships/deletion paths: no explicit relationship declared on this class; incoming/backref relationships may exist.

Direct app usage: `_project_completion_counts`, `projects_run_code`, `projects_list`, `projects_delete`, `projects_new`, `projects_show`, `projects_export`, `projects_edit`, `projects_update_meta`, `projects_recalculate_points`, `projects_publish`, `projects_task_move`, `projects_add_dependency`, `projects_assign_group`, `projects_remove_group_assignment`, `projects_add_deadline_override`, `projects_remove_deadline_override`, `projects_task_new`, `projects_task_import`, `projects_task_edit`, `projects_task_delete`, `student_projects`, `student_project_detail`, `project_task_take`, `project_task_submission_self_view`, `projects_task_export`, `project_reset_student_progress`, `projects_submission_task_validate`, `projects_submission_task_need_rework`, `projects_submission_task_reset`, `projects_task_log_run`, `projects_submissions_overview`, `projects_student_submissions`, `projects_submission_task_detail`, `projects_reviews`.
Incoming FK deletion actions: `ProjectDeadlineOverride.project_id` -> `projects.id` (CASCADE); `ProjectGroupAssignment.project_id` -> `projects.id` (CASCADE); `ProjectDependency.project_id` -> `projects.id` (CASCADE); `ProjectDependency.prerequisite_id` -> `projects.id` (CASCADE); `ProjectTask.project_id` -> `projects.id` (CASCADE); `ProjectTaskSubmission.project_id` -> `projects.id` (CASCADE) ORM cascades/backrefs above may add deletion behavior independently.


#### `ProjectDeadlineOverride`

Source: [models.py:335](../../../models.py#L335). Unique project/student extension. Staff mutation additionally checks mentor review scope and project visibility on creation; no offering context.

| Field | Exact SQLAlchemy declaration |
| --- | --- |
| `id` | `db.Column(db.Integer, primary_key=True)` |
| `project_id` | `db.Column(db.Integer, db.ForeignKey('projects.id', ondelete='CASCADE'), nullable=False)` |
| `student_id` | `db.Column(db.Integer, db.ForeignKey('students.id', ondelete='CASCADE'), nullable=False)` |
| `deadline_at` | `db.Column(db.DateTime, nullable=False)` |
| `created_by_user_id` | `db.Column(db.Integer, db.ForeignKey('users.id', ondelete='SET NULL'), nullable=True)` |
| `created_at` | `db.Column(db.DateTime, default=datetime.utcnow, nullable=False)` |
| `updated_at` | `db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)` |

Constraints: `(UniqueConstraint('project_id', 'student_id', name='uq_project_deadline_override_student'),)`

Relationships/deletion paths: `project = db.relationship('Project', backref=db.backref('deadline_overrides', cascade='all,delete-orphan'))`; `student = db.relationship('Student')`; `created_by = db.relationship('User')`

Direct app usage: `_project_deadline_override_for_student`, `projects_show`, `projects_add_deadline_override`, `projects_remove_deadline_override`.
Incoming FK deletion actions: no declared incoming foreign keys. ORM cascades/backrefs above may add deletion behavior independently.


#### `ProjectGroupAssignment`

Source: [models.py:384](../../../models.py#L384). Global project targeting with optional group/applies_to_all. Handler prevents some duplicate choices; no relational exactly-one scope constraint or uniqueness is declared.

| Field | Exact SQLAlchemy declaration |
| --- | --- |
| `id` | `db.Column(db.Integer, primary_key=True)` |
| `project_id` | `db.Column(db.Integer, db.ForeignKey('projects.id', ondelete='CASCADE'), nullable=False)` |
| `group_id` | `db.Column(db.Integer, db.ForeignKey('student_groups.id', ondelete='CASCADE'), nullable=True)` |
| `applies_to_all` | `db.Column(db.Boolean, nullable=False, default=False)` |
| `is_required` | `db.Column(db.Boolean, nullable=False, default=True)` |
| `created_at` | `db.Column(db.DateTime, default=datetime.utcnow, nullable=False)` |

Constraints: no additional table-level constraints declared.

Relationships/deletion paths: `project = db.relationship('Project', backref=db.backref('group_assignments', cascade='all,delete-orphan'))`; `group = db.relationship('StudentGroup')`

Direct app usage: `projects_show`, `projects_export`, `projects_assign_group`, `projects_remove_group_assignment`.
Incoming FK deletion actions: no declared incoming foreign keys. ORM cascades/backrefs above may add deletion behavior independently.


#### `ProjectDependency`

Source: [models.py:396](../../../models.py#L396). Project-to-project prerequisites. Handler prevents self-edge and checks duplicate before insert; no DB unique pair or graph-cycle constraint.

| Field | Exact SQLAlchemy declaration |
| --- | --- |
| `id` | `db.Column(db.Integer, primary_key=True)` |
| `project_id` | `db.Column(db.Integer, db.ForeignKey('projects.id', ondelete='CASCADE'), nullable=False)` |
| `prerequisite_id` | `db.Column(db.Integer, db.ForeignKey('projects.id', ondelete='CASCADE'), nullable=False)` |

Constraints: no additional table-level constraints declared.

Relationships/deletion paths: `project = db.relationship('Project', foreign_keys=[project_id], backref=db.backref('dependencies', cascade='all,delete-orphan'))`; `prerequisite = db.relationship('Project', foreign_keys=[prerequisite_id])`

Direct app usage: `projects_show`, `projects_export`, `projects_add_dependency`.
Incoming FK deletion actions: no declared incoming foreign keys. ORM cascades/backrefs above may add deletion behavior independently.


#### `ProjectTask`

Source: [models.py:405](../../../models.py#L405). Ordered assessment/tutorial definition with JSON questions and optional resource metadata. Generic staff create/edit/import/delete; learner access follows project gates. Published tasks are not immutable versions.

| Field | Exact SQLAlchemy declaration |
| --- | --- |
| `id` | `db.Column(db.Integer, primary_key=True)` |
| `project_id` | `db.Column(db.Integer, db.ForeignKey('projects.id', ondelete='CASCADE'), nullable=False)` |
| `task_kind` | `db.Column(db.String(32), nullable=False, default='assessment')` |
| `title` | `db.Column(db.String(255), nullable=False)` |
| `description` | `db.Column(db.Text, nullable=True)` |
| `instructions` | `db.Column(db.Text, nullable=True)` |
| `questions_json` | `db.Column(JSONText, nullable=False)` |
| `resource_file` | `db.Column(JSONText, nullable=True)` |
| `required` | `db.Column(db.Boolean, nullable=False, default=True)` |
| `auto_grade` | `db.Column(db.Boolean, nullable=False, default=True)` |
| `requires_review` | `db.Column(db.Boolean, nullable=False, default=False)` |
| `order_index` | `db.Column(db.Integer, nullable=False, default=0)` |
| `created_at` | `db.Column(db.DateTime, default=datetime.utcnow, nullable=False)` |

Constraints: no additional table-level constraints declared.

Relationships/deletion paths: `project = db.relationship('Project', backref=db.backref('tasks', cascade='all,delete-orphan', order_by='ProjectTask.order_index'))`

Direct app usage: `_import_project_tasks_from_config`, `projects_run_code`, `projects_show`, `projects_export`, `projects_task_move`, `projects_task_new`, `projects_task_edit`, `projects_task_delete`, `project_task_take`, `project_task_submission_self_view`, `projects_task_export`, `project_task_tutorial_download`, `project_task_resource_download`, `projects_submission_task_validate`, `projects_submission_task_need_rework`, `projects_submission_task_reset`, `projects_task_log_run`, `projects_submission_task_detail`.
Incoming FK deletion actions: `ProjectTaskSubmission.task_id` -> `project_tasks.id` (CASCADE) ORM cascades/backrefs above may add deletion behavior independently.


#### `ProjectTaskSubmission`

Source: [models.py:423](../../../models.py#L423). One current row per task/student with global project linkage, file answers and status. Learner self scope; review helpers restrict mentors. Independent project_id/task_id FKs do not enforce matching parent pair.

| Field | Exact SQLAlchemy declaration |
| --- | --- |
| `id` | `db.Column(db.Integer, primary_key=True)` |
| `task_id` | `db.Column(db.Integer, db.ForeignKey('project_tasks.id', ondelete='CASCADE'), index=True, nullable=False)` |
| `project_id` | `db.Column(db.Integer, db.ForeignKey('projects.id', ondelete='CASCADE'), index=True, nullable=False)` |
| `student_id` | `db.Column(db.Integer, db.ForeignKey('students.id', ondelete='SET NULL'), index=True, nullable=True)` |
| `student_name` | `db.Column(db.String(120), nullable=True)` |
| `answers_json` | `db.Column(JSONText, nullable=False, default=dict)` |
| `run_logs` | `db.Column(JSONText, nullable=False, default=list)` |
| `status` | `db.Column(db.String(32), nullable=False, default='in_progress')` |
| `started_at` | `db.Column(db.DateTime, default=datetime.utcnow, nullable=False)` |
| `submitted_at` | `db.Column(db.DateTime, nullable=True)` |
| `last_activity_at` | `db.Column(db.DateTime, default=datetime.utcnow, nullable=False)` |
| `ip_address` | `db.Column(db.String(64), nullable=True)` |
| `score` | `db.Column(db.Float, default=0.0, nullable=False)` |
| `max_score` | `db.Column(db.Float, default=0.0, nullable=False)` |
| `review_notes` | `db.Column(db.Text, nullable=True)` |

Constraints: `(UniqueConstraint('task_id', 'student_id', name='uq_project_task_student'),)`

Relationships/deletion paths: `task = db.relationship('ProjectTask', backref=db.backref('submissions', cascade='all,delete-orphan'))`; `project = db.relationship('Project')`; `student = db.relationship('Student')`

Direct app usage: `_detect_code_similarity`, `_project_task_submission`, `_complete_tutorial_task`, `_apply_review_scope_to_submission_query`, `_project_completion_counts`, `projects_run_code`, `projects_recalculate_points`, `project_task_take`, `project_task_submission_self_view`, `project_task_file_download`, `project_task_plot_download`, `project_reset_student_progress`, `projects_submission_task_validate`, `projects_submission_task_need_rework`, `projects_submission_task_reset`, `projects_task_log_run`, `projects_submissions_overview`, `projects_student_submissions`, `projects_submission_task_detail`, `projects_reviews`, `projects_reviews_mine`, `projects_review_detail`, `projects_review_decision`, `mentor_dashboard`, `admin_review_dashboard`, `student_private_notes`, `warnings_student_detail`.
Incoming FK deletion actions: `ProjectTaskAttempt.submission_id` -> `project_task_submissions.id` (CASCADE) ORM cascades/backrefs above may add deletion behavior independently.


#### `ProjectTaskAttempt`

Source: [models.py:449](../../../models.py#L449). Numbered submitted answer/run/grading snapshots and reviewer history. Reviews mutate attempt status/notes/reviewer timestamps; not storage-enforced append-only. Parent reset/deletion cascades history.

| Field | Exact SQLAlchemy declaration |
| --- | --- |
| `id` | `db.Column(db.Integer, primary_key=True)` |
| `submission_id` | `db.Column(db.Integer, db.ForeignKey('project_task_submissions.id', ondelete='CASCADE'), index=True, nullable=False)` |
| `attempt_number` | `db.Column(db.Integer, nullable=False, default=1)` |
| `answers_json` | `db.Column(JSONText, nullable=False, default=dict)` |
| `run_logs` | `db.Column(JSONText, nullable=False, default=list)` |
| `status` | `db.Column(db.String(32), nullable=False, default='submitted')` |
| `score` | `db.Column(db.Float, default=0.0, nullable=False)` |
| `max_score` | `db.Column(db.Float, default=0.0, nullable=False)` |
| `grading_json` | `db.Column(JSONText, nullable=True)` |
| `submitted_at` | `db.Column(db.DateTime, nullable=True)` |
| `reviewed_at` | `db.Column(db.DateTime, nullable=True)` |
| `reviewed_by_user_id` | `db.Column(db.Integer, db.ForeignKey('users.id', ondelete='SET NULL'), nullable=True)` |
| `review_notes` | `db.Column(db.Text, nullable=True)` |
| `created_at` | `db.Column(db.DateTime, default=datetime.utcnow, nullable=False)` |

Constraints: `(UniqueConstraint('submission_id', 'attempt_number', name='uq_project_task_attempt_number'),)`

Relationships/deletion paths: `submission = db.relationship('ProjectTaskSubmission', backref=db.backref('attempts', cascade='all,delete-orphan', order_by='ProjectTaskAttempt.attempt_number'))`; `reviewer = db.relationship('User')`

Direct app usage: `_latest_task_attempt`, `_next_task_attempt_number`, `project_task_take`, `project_task_file_download`, `project_task_plot_download`, `projects_submission_task_detail`, `projects_reviews_mine`, `projects_review_detail`, `projects_review_decision`, `admin_review_dashboard`.
Incoming FK deletion actions: no declared incoming foreign keys. ORM cascades/backrefs above may add deletion behavior independently.


### Classroom and activity

#### `StudentStats`

Source: [models.py:276](../../../models.py#L276). Global per-student speaking counters/round marker. Spotlight completion mutates it under generic staff auth. Not scoped to a course, section or teaching session.

| Field | Exact SQLAlchemy declaration |
| --- | --- |
| `student_id` | `db.Column(db.Integer, db.ForeignKey('students.id', ondelete='CASCADE'), primary_key=True)` |
| `times_spoken` | `db.Column(db.Integer, default=0, nullable=False)` |
| `last_spoken_at` | `db.Column(db.DateTime)` |
| `current_round_done` | `db.Column(db.Boolean, default=False, nullable=False)` |

Constraints: no additional table-level constraints declared.

Relationships/deletion paths: no explicit relationship declared on this class; incoming/backref relationships may exist.

Direct app usage: `_eligible_students`, `spotlight_complete`.
Incoming FK deletion actions: no declared incoming foreign keys. ORM cascades/backrefs above may add deletion behavior independently.


#### `StudentLogSession`

Source: [models.py:283](../../../models.py#L283). Activity intervals derived from requests/heartbeats; leaderboard aggregation reads them. No course/section or Auth session identifier.

| Field | Exact SQLAlchemy declaration |
| --- | --- |
| `id` | `db.Column(db.Integer, primary_key=True)` |
| `student_id` | `db.Column(db.Integer, db.ForeignKey('students.id', ondelete='CASCADE'), index=True, nullable=False)` |
| `started_at` | `db.Column(db.DateTime, default=datetime.utcnow, nullable=False)` |
| `last_activity_at` | `db.Column(db.DateTime, default=datetime.utcnow, nullable=False)` |
| `ended_at` | `db.Column(db.DateTime, default=datetime.utcnow, nullable=False)` |
| `created_at` | `db.Column(db.DateTime, default=datetime.utcnow, nullable=False)` |

Constraints: no additional table-level constraints declared.

Relationships/deletion paths: `student = db.relationship('Student')`

Direct app usage: `_touch_student_log_session`, `_compute_logtime_values`.
Incoming FK deletion actions: no declared incoming foreign keys. ORM cascades/backrefs above may add deletion behavior independently.


#### `Intervention`

Source: [models.py:294](../../../models.py#L294). Picked/running/completed/skipped classroom participation. section is free text; generic staff APIs can address intervention IDs. Skip lacks the same source-state guard as start/complete.

| Field | Exact SQLAlchemy declaration |
| --- | --- |
| `id` | `db.Column(db.Integer, primary_key=True)` |
| `student_id` | `db.Column(db.Integer, db.ForeignKey('students.id', ondelete='SET NULL'))` |
| `student_name` | `db.Column(db.String(120))` |
| `section` | `db.Column(db.String(120))` |
| `duration_sec` | `db.Column(db.Integer, default=120, nullable=False)` |
| `started_at` | `db.Column(db.DateTime)` |
| `ended_at` | `db.Column(db.DateTime)` |
| `status` | `db.Column(db.String(20), default='picked', nullable=False)` |
| `created_at` | `db.Column(db.DateTime, default=datetime.utcnow, nullable=False)` |

Constraints: no additional table-level constraints declared.

Relationships/deletion paths: no explicit relationship declared on this class; incoming/backref relationships may exist.

Direct app usage: `spotlight_pick`, `spotlight_start`, `spotlight_complete`, `spotlight_skip`.
Incoming FK deletion actions: no declared incoming foreign keys. ORM cascades/backrefs above may add deletion behavior independently.


#### `AttendanceSheet`

Source: [models.py:108](../../../models.py#L108). Dated group/all-student attendance sheet, created under _is_staff. group/name snapshots and creator; no offering or actual Section entity.

| Field | Exact SQLAlchemy declaration |
| --- | --- |
| `id` | `db.Column(db.Integer, primary_key=True)` |
| `group_id` | `db.Column(db.Integer, db.ForeignKey('student_groups.id', ondelete='SET NULL'), nullable=True)` |
| `group_name` | `db.Column(db.String(120), nullable=True)` |
| `title` | `db.Column(db.String(120), nullable=False, default='Session')` |
| `date` | `db.Column(db.Date, nullable=False)` |
| `created_at` | `db.Column(db.DateTime, default=datetime.utcnow, nullable=False)` |
| `created_by_user_id` | `db.Column(db.Integer, db.ForeignKey('users.id', ondelete='SET NULL'), nullable=True)` |

Constraints: no additional table-level constraints declared.

Relationships/deletion paths: `group = db.relationship('StudentGroup')`; `creator = db.relationship('User')`

Direct app usage: `attendance_list`, `attendance_new`, `attendance_sheet`.
Incoming FK deletion actions: `AttendanceEntry.sheet_id` -> `attendance_sheets.id` (CASCADE) ORM cascades/backrefs above may add deletion behavior independently.


#### `AttendanceEntry`

Source: [models.py:121](../../../models.py#L121). One student per sheet; statuses/notes updated by staff sheet handler. Student/name snapshot can survive nullable student FK where DB enforcement applies.

| Field | Exact SQLAlchemy declaration |
| --- | --- |
| `id` | `db.Column(db.Integer, primary_key=True)` |
| `sheet_id` | `db.Column(db.Integer, db.ForeignKey('attendance_sheets.id', ondelete='CASCADE'), nullable=False)` |
| `student_id` | `db.Column(db.Integer, db.ForeignKey('students.id', ondelete='SET NULL'), nullable=True)` |
| `student_name` | `db.Column(db.String(120), nullable=True)` |
| `status` | `db.Column(db.String(16), nullable=False, default='present')` |
| `notes` | `db.Column(db.Text, nullable=True)` |
| `created_at` | `db.Column(db.DateTime, default=datetime.utcnow, nullable=False)` |
| `updated_at` | `db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)` |

Constraints: `(UniqueConstraint('sheet_id', 'student_id', name='uq_attendance_sheet_student'),)`

Relationships/deletion paths: `sheet = db.relationship('AttendanceSheet', backref=db.backref('entries', cascade='all,delete-orphan'))`; `student = db.relationship('Student')`

Direct app usage: `attendance_new`.
Incoming FK deletion actions: no declared incoming foreign keys. ORM cascades/backrefs above may add deletion behavior independently.


### Communication and results

#### `Announcement`

Source: [models.py:139](../../../models.py#L139). Staff-authored targeted in-app announcement. All _is_staff roles, including mentors, can select global/all groups in this handler; no course ownership.

| Field | Exact SQLAlchemy declaration |
| --- | --- |
| `id` | `db.Column(db.Integer, primary_key=True)` |
| `title` | `db.Column(db.String(255), nullable=False)` |
| `body` | `db.Column(db.Text, nullable=False)` |
| `created_at` | `db.Column(db.DateTime, default=datetime.utcnow, nullable=False)` |
| `created_by_user_id` | `db.Column(db.Integer, db.ForeignKey('users.id', ondelete='SET NULL'), nullable=True, index=True)` |
| `target_group_id` | `db.Column(db.Integer, db.ForeignKey('student_groups.id', ondelete='SET NULL'), nullable=True, index=True)` |
| `target_group_name` | `db.Column(db.String(120), nullable=True)` |

Constraints: no additional table-level constraints declared.

Relationships/deletion paths: `creator = db.relationship('User')`; `target_group = db.relationship('StudentGroup')`

Direct app usage: `_student_unseen_announcement_deliveries`, `announcements_admin`.
Incoming FK deletion actions: `AnnouncementDelivery.announcement_id` -> `announcements.id` (CASCADE) ORM cascades/backrefs above may add deletion behavior independently.


#### `AnnouncementDelivery`

Source: [models.py:152](../../../models.py#L152). Snapshot of recipients plus seen_at; unique announcement/student. Own student action checks IDs against current student; staff delivery summaries use announcement ownership only.

| Field | Exact SQLAlchemy declaration |
| --- | --- |
| `id` | `db.Column(db.Integer, primary_key=True)` |
| `announcement_id` | `db.Column(db.Integer, db.ForeignKey('announcements.id', ondelete='CASCADE'), nullable=False, index=True)` |
| `student_id` | `db.Column(db.Integer, db.ForeignKey('students.id', ondelete='CASCADE'), nullable=False, index=True)` |
| `created_at` | `db.Column(db.DateTime, default=datetime.utcnow, nullable=False)` |
| `seen_at` | `db.Column(db.DateTime, nullable=True)` |

Constraints: `(UniqueConstraint('announcement_id', 'student_id', name='uq_announcement_delivery_student'),)`

Relationships/deletion paths: `announcement = db.relationship('Announcement', backref=db.backref('deliveries', cascade='all,delete-orphan', order_by='AnnouncementDelivery.created_at.asc()'))`; `student = db.relationship('Student')`

Direct app usage: `_student_unseen_announcement_deliveries`, `student_announcements_mark_seen`, `announcements_admin`.
Incoming FK deletion actions: no declared incoming foreign keys. ORM cascades/backrefs above may add deletion behavior independently.


#### `BlogPost`

Source: [models.py:356](../../../models.py#L356). Published posts publicly readable. _is_staff plus generic staff decorator for authors/editors; no offering audience. Deleting an author has declared CASCADE to posts.

| Field | Exact SQLAlchemy declaration |
| --- | --- |
| `id` | `db.Column(db.Integer, primary_key=True)` |
| `title` | `db.Column(db.String(255), nullable=False)` |
| `slug` | `db.Column(db.String(255), unique=True, nullable=True)` |
| `body` | `db.Column(db.Text, nullable=False)` |
| `created_at` | `db.Column(db.DateTime, server_default=func.now(), nullable=False)` |
| `updated_at` | `db.Column(db.DateTime, server_default=func.now(), onupdate=func.now())` |
| `author_id` | `db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False)` |
| `is_published` | `db.Column(db.Boolean, nullable=False, default=True)` |

Constraints: no additional table-level constraints declared.

Relationships/deletion paths: `author = db.relationship('User', backref='blog_posts')`; `comments = db.relationship('BlogComment', back_populates='post', cascade='all,delete-orphan')`

Direct app usage: `_paginate_posts`, `blog_index`, `blog_post_detail`, `blog_add_comment`, `blog_new`, `blog_edit`, `blog_delete`, `_paginate_posts`.
Incoming FK deletion actions: `BlogComment.post_id` -> `blog_posts.id` (CASCADE) ORM cascades/backrefs above may add deletion behavior independently.


#### `BlogComment`

Source: [models.py:370](../../../models.py#L370). Authenticated staff/student comments on published posts. Student comment has null staff author FK plus name snapshot; distinction is not a central identity relation.

| Field | Exact SQLAlchemy declaration |
| --- | --- |
| `id` | `db.Column(db.Integer, primary_key=True)` |
| `post_id` | `db.Column(db.Integer, db.ForeignKey('blog_posts.id', ondelete='CASCADE'), nullable=False)` |
| `author_id` | `db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=True)` |
| `author_name` | `db.Column(db.String(120), nullable=True)` |
| `body` | `db.Column(db.Text, nullable=False)` |
| `created_at` | `db.Column(db.DateTime, server_default=func.now(), nullable=False)` |
| `updated_at` | `db.Column(db.DateTime, server_default=func.now(), onupdate=func.now())` |

Constraints: no additional table-level constraints declared.

Relationships/deletion paths: `post = db.relationship('BlogPost', back_populates='comments')`; `author = db.relationship('User', backref='blog_comments')`

Direct app usage: `blog_post_detail`, `blog_add_comment`.
Incoming FK deletion actions: no declared incoming foreign keys. ORM cascades/backrefs above may add deletion behavior independently.


#### `Grade`

Source: [models.py:306](../../../models.py#L306). Global student grade ledger keyed by free-text assignment. Staff create/update/import/export have no mentor-scoped queryset; students see own grades. Automatic project award checks title-derived label, without a unique source constraint.

| Field | Exact SQLAlchemy declaration |
| --- | --- |
| `id` | `db.Column(db.Integer, primary_key=True)` |
| `student_id` | `db.Column(db.Integer, db.ForeignKey('students.id', ondelete='CASCADE'), index=True, nullable=False)` |
| `student_name` | `db.Column(db.String(120), nullable=False)` |
| `assignment` | `db.Column(db.String(255), nullable=False)` |
| `score` | `db.Column(db.Float, nullable=False, default=0.0)` |
| `max_score` | `db.Column(db.Float, nullable=False, default=0.0)` |
| `remarks` | `db.Column(db.Text, nullable=True)` |
| `created_at` | `db.Column(db.DateTime, default=datetime.utcnow, nullable=False)` |
| `updated_at` | `db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)` |

Constraints: no additional table-level constraints declared.

Relationships/deletion paths: `student = db.relationship('Student')`

Direct app usage: `_grades_query`, `_create_grade_entry`, `_award_project_points_if_needed`, `_compute_leaderboard_rows`, `projects_recalculate_points`, `project_reset_student_progress`, `grades_update`, `student_grades`.
Incoming FK deletion actions: no declared incoming foreign keys. ORM cascades/backrefs above may add deletion behavior independently.


#### `Leaderboard`

Source: [models.py:170](../../../models.py#L170). Saved global/group metric definition and JSON activity parameters. _is_staff manages; all authenticated students/staff can view published boards, without group-membership restriction.

| Field | Exact SQLAlchemy declaration |
| --- | --- |
| `id` | `db.Column(db.Integer, primary_key=True)` |
| `title` | `db.Column(db.String(255), nullable=False)` |
| `metric` | `db.Column(db.String(64), nullable=False)` |
| `group_id` | `db.Column(db.Integer, db.ForeignKey('student_groups.id', ondelete='SET NULL'), nullable=True)` |
| `params_json` | `db.Column(JSONText, nullable=True)` |
| `is_published` | `db.Column(db.Boolean, nullable=False, default=False)` |
| `created_at` | `db.Column(db.DateTime, default=datetime.utcnow, nullable=False)` |
| `updated_at` | `db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)` |

Constraints: no additional table-level constraints declared.

Relationships/deletion paths: `group = db.relationship('StudentGroup')`

Direct app usage: `leaderboards_admin`, `leaderboards_public`, `leaderboard_view`.
Incoming FK deletion actions: no declared incoming foreign keys. ORM cascades/backrefs above may add deletion behavior independently.


## 3. Complete route catalog

`U` = decorator `require_user()`; it checks authentication, **not admin ownership**. `S` = `require_student()`. `H` = handler-local account checks, listed by exact guard/helper symbols. `CSRF` means the handler calls verify_csrf/verify_json_csrf or HMAC comparison; it is not a global guarantee across all branches. `R` helpers implement mentor review scoping. Every route needs to be read together with its workflow below. A direct-model list is not a claim that all those models are written; `DB write` indicates visible session add/delete/commit/flush or bulk delete, while called helpers can have additional effects. GETs may mutate state as noted in workflows.

### Identity, home and activity (9)

| Method / route | Handler and source | Explicit access / integrity checks | Data dependencies / writes |
| --- | --- | --- | --- |
| POST `/api/student/ping` | [`student_ping`](../../../app.py#L2409) | H: current_student; CSRF | helpers/session/templates; DB write |
| GET/POST `/login` | [`login`](../../../app.py#L2458) | H: current_student/current_user; CSRF | `Student`, `User`; DB write |
| GET `/logout` | [`logout`](../../../app.py#L2506) | H: no direct account resolver; delegated/public | helpers/session/templates |
| GET/POST `/password/new` | [`password_new`](../../../app.py#L2513) | H: current_student/current_user; CSRF | `Student`, `User`; DB write |
| GET `/` | [`index`](../../../app.py#L2554) | H: current_student/current_user; handler role branch | `Exam` |
| GET `/students/online` | [`students_online`](../../../app.py#L2833) | U; `_is_staff` | `Student` |
| GET `/thanks` | [`thanks`](../../../app.py#L8813) | H: current_user | helpers/session/templates |
| GET `/dashboard` | [`dashboard_for_role`](../../../app.py#L8818) | U; handler role branch | helpers/session/templates |
| GET `/student` | [`student_home`](../../../app.py#L8828) | S | helpers/session/templates |

### Announcements (2)

| Method / route | Handler and source | Explicit access / integrity checks | Data dependencies / writes |
| --- | --- | --- | --- |
| POST `/student/announcements/mark-seen` | [`student_announcements_mark_seen`](../../../app.py#L2427) | S; CSRF | `AnnouncementDelivery`; DB write |
| GET/POST `/announcements` | [`announcements_admin`](../../../app.py#L5642) | U; `_is_staff`; CSRF | `Announcement`, `AnnouncementDelivery`, `Student`, `StudentGroup`, `StudentGroupMembership`; DB write |

### Blog (6)

| Method / route | Handler and source | Explicit access / integrity checks | Data dependencies / writes |
| --- | --- | --- | --- |
| GET `/blog` | [`blog_list`](../../../app.py#L2688) | H: no direct account resolver; delegated/public | helpers/session/templates |
| GET `/blog/<int:post_id>` | [`blog_post_detail`](../../../app.py#L2692) | H: current_user | `BlogComment`, `BlogPost` |
| POST `/blog/<int:post_id>/comments` | [`blog_add_comment`](../../../app.py#L2705) | H: current_student/current_user; CSRF | `BlogComment`, `BlogPost`, `User`; DB write |
| GET/POST `/blog/new` | [`blog_new`](../../../app.py#L2740) | U; `_is_staff`; CSRF | `BlogPost`; DB write |
| GET/POST `/blog/<int:post_id>/edit` | [`blog_edit`](../../../app.py#L2778) | U; `_is_staff`; CSRF | `BlogPost`; DB write |
| POST `/blog/<int:post_id>/delete` | [`blog_delete`](../../../app.py#L2820) | U; `_is_staff`; CSRF | `BlogPost`; DB write |

### Spotlight (6)

| Method / route | Handler and source | Explicit access / integrity checks | Data dependencies / writes |
| --- | --- | --- | --- |
| GET `/spotlight` | [`spotlight_page`](../../../app.py#L2855) | U | helpers/session/templates |
| GET `/api/spotlight/candidates` | [`spotlight_candidates`](../../../app.py#L2864) | U | `Student` |
| POST `/api/spotlight/pick` | [`spotlight_pick`](../../../app.py#L2874) | U; CSRF | `Intervention`; DB write |
| POST `/api/spotlight/start` | [`spotlight_start`](../../../app.py#L2890) | U; CSRF | `Intervention`; DB write |
| POST `/api/spotlight/complete` | [`spotlight_complete`](../../../app.py#L2905) | U; CSRF | `Intervention`, `StudentStats`; DB write |
| POST `/api/spotlight/skip` | [`spotlight_skip`](../../../app.py#L2934) | U; CSRF | `Intervention`; DB write |

### Forms (9)

| Method / route | Handler and source | Explicit access / integrity checks | Data dependencies / writes |
| --- | --- | --- | --- |
| GET `/forms` | [`forms_list`](../../../app.py#L2948) | U | `Form` |
| GET/POST `/forms/new` | [`forms_new`](../../../app.py#L2954) | U; CSRF | `Form`; DB write |
| GET `/f/<code>` | [`form_render`](../../../app.py#L2981) | H: current_student/current_user | `Form`, `FormResponse` |
| POST `/forms/<code>/open` | [`forms_open`](../../../app.py#L3022) | U; CSRF | `Form`; DB write |
| POST `/forms/<code>/close` | [`forms_close`](../../../app.py#L3035) | U; CSRF | `Form`; DB write |
| POST `/api/forms/<code>/responses` | [`form_submit`](../../../app.py#L3048) | H: current_student; CSRF | `Form`, `FormResponse`; DB write |
| GET `/forms/<code>/qr` | [`forms_qr_page`](../../../app.py#L3082) | U | `Form` |
| GET `/forms/<code>/qr.png` | [`forms_qr_png`](../../../app.py#L3095) | U | `Form` |
| GET `/forms/<code>/results` | [`forms_results`](../../../app.py#L3119) | U | `Form` |

### Exams (11)

| Method / route | Handler and source | Explicit access / integrity checks | Data dependencies / writes |
| --- | --- | --- | --- |
| GET `/exams` | [`exams_list`](../../../app.py#L4762) | U | `Exam` |
| GET/POST `/exams/new` | [`exams_new`](../../../app.py#L4779) | U; CSRF | `Exam`; DB write |
| GET `/exams/<code>` | [`exams_show`](../../../app.py#L4848) | U | `Exam`, `ExamSubmission` |
| GET `/exams/<code>/submissions/<int:submission_id>/download` | [`exams_download_submission`](../../../app.py#L4864) | U | `Exam`, `ExamSubmission` |
| POST `/exams/<code>/open` | [`exams_open`](../../../app.py#L4896) | U; CSRF | `Exam`; DB write |
| POST `/exams/<code>/close` | [`exams_close`](../../../app.py#L4905) | U; CSRF | `Exam`; DB write |
| POST `/exams/<code>/password` | [`exams_update_password`](../../../app.py#L4914) | U; CSRF | `Exam`; DB write |
| GET/POST `/exam/<code>` | [`exam_take`](../../../app.py#L4923) | `_exam_has_access`; H: current_student/current_user; CSRF | `Exam`, `ExamSubmission`; DB write |
| POST `/api/exams/<code>/log-run` | [`exams_log_run`](../../../app.py#L5280) | `_exam_has_access`; H: current_student; CSRF | `Exam`, `ExamSubmission`; DB write |
| POST `/api/exams/<code>/run-code` | [`exams_run_code`](../../../app.py#L5317) | `_exam_has_access`; H: current_student; CSRF | `Exam`, `ExamSubmission`; DB write |
| GET `/projects/tasks/examples/<example_name>` | [`projects_tasks_example_download`](../../../app.py#L6532) | U | helpers/session/templates |

### Projects and reviews (44)

| Method / route | Handler and source | Explicit access / integrity checks | Data dependencies / writes |
| --- | --- | --- | --- |
| POST `/api/projects/<code>/tasks/<int:task_id>/run-code` | [`projects_run_code`](../../../app.py#L5371) | `_project_deadline_passed_for_student`; `_project_dependencies_met`; `_project_visible_to_student`; H: current_student; CSRF | `Project`, `ProjectTask`, `ProjectTaskSubmission`; DB write |
| GET `/projects` | [`projects_list`](../../../app.py#L6046) | U | `Project` |
| POST `/projects/<code>/delete` | [`projects_delete`](../../../app.py#L6057) | U; CSRF | `Project`; DB write |
| GET/POST `/projects/new` | [`projects_new`](../../../app.py#L6067) | U; CSRF | `Project`; DB write |
| GET `/projects/<code>` | [`projects_show`](../../../app.py#L6142) | U; `_apply_review_scope_to_student_query`; `_apply_review_scope_to_student_query(Student.query, user, allowed_student_ids=allowed_student_ids).order_by`; `_apply_review_scope_to_student_query(Student.query, user, allowed_student_ids=allowed_student_ids).order_by(Student.name.asc(), Student.email.asc()).all`; `_project_visible_to_student`; `_restricted_review_student_ids` | `Project`, `ProjectDeadlineOverride`, `ProjectDependency`, `ProjectGroupAssignment`, `ProjectTask`, `Student`, `StudentGroup` |
| GET `/projects/<code>/export` | [`projects_export`](../../../app.py#L6193) | U | `Project`, `ProjectDependency`, `ProjectGroupAssignment`, `ProjectTask` |
| GET/POST `/projects/<code>/edit` | [`projects_edit`](../../../app.py#L6228) | U; CSRF | `Project`; DB write |
| POST `/projects/<code>/update-meta` | [`projects_update_meta`](../../../app.py#L6289) | U; CSRF | `Project`; DB write |
| POST `/projects/<code>/recalculate-points` | [`projects_recalculate_points`](../../../app.py#L6307) | U; CSRF | `Grade`, `Project`, `ProjectTaskSubmission`, `Student`; DB write |
| POST `/projects/<code>/publish` | [`projects_publish`](../../../app.py#L6345) | U; CSRF | `Project`; DB write |
| POST `/projects/<code>/tasks/<int:task_id>/move` | [`projects_task_move`](../../../app.py#L6356) | U; CSRF | `Project`, `ProjectTask`; DB write |
| POST `/projects/<code>/dependencies` | [`projects_add_dependency`](../../../app.py#L6390) | U; CSRF | `Project`, `ProjectDependency`; DB write |
| POST `/projects/<code>/groups` | [`projects_assign_group`](../../../app.py#L6406) | U; CSRF | `Project`, `ProjectGroupAssignment`, `StudentGroup`; DB write |
| POST `/projects/<code>/groups/<int:assignment_id>/remove` | [`projects_remove_group_assignment`](../../../app.py#L6448) | U; CSRF | `Project`, `ProjectGroupAssignment`; DB write |
| POST `/projects/<code>/deadline-overrides` | [`projects_add_deadline_override`](../../../app.py#L6460) | U; `_can_user_review_student`; `_project_visible_to_student`; `_restricted_review_student_ids`; CSRF | `Project`, `ProjectDeadlineOverride`, `Student`; DB write |
| POST `/projects/<code>/deadline-overrides/<int:override_id>/remove` | [`projects_remove_deadline_override`](../../../app.py#L6504) | U; `_can_user_review_student`; `_restricted_review_student_ids`; CSRF | `Project`, `ProjectDeadlineOverride`; DB write |
| GET `/projects/tasks/schema` | [`projects_tasks_schema`](../../../app.py#L6521) | U | helpers/session/templates |
| GET/POST `/projects/<code>/tasks/new` | [`projects_task_new`](../../../app.py#L6549) | U; CSRF | `Project`, `ProjectTask`; DB write |
| GET/POST `/projects/<code>/tasks/import` | [`projects_task_import`](../../../app.py#L6628) | U; CSRF | `Project`; DB write |
| GET/POST `/projects/<code>/tasks/<int:task_id>/edit` | [`projects_task_edit`](../../../app.py#L6673) | U; CSRF | `Project`, `ProjectTask`; DB write |
| POST `/projects/<code>/tasks/<int:task_id>/delete` | [`projects_task_delete`](../../../app.py#L6763) | U; CSRF | `Project`, `ProjectTask`; DB write |
| GET `/student/projects` | [`student_projects`](../../../app.py#L6776) | S; `_project_deadline_for_student`; `_project_deadline_passed_for_student`; `_project_dependencies_met`; `_project_visible_to_student` | `Project` |
| GET `/student/projects/<code>` | [`student_project_detail`](../../../app.py#L6877) | S; `_project_deadline_for_student`; `_project_deadline_passed_for_student`; `_project_dependencies_met`; `_project_visible_to_student` | `Project` |
| GET/POST `/projects/<code>/task/<int:task_id>` | [`project_task_take`](../../../app.py#L6951) | S; `_project_deadline_for_student`; `_project_deadline_passed_for_student`; `_project_dependencies_met`; `_project_visible_to_student`; CSRF | `Project`, `ProjectTask`, `ProjectTaskAttempt`, `ProjectTaskSubmission`; DB write |
| GET `/student/projects/<code>/tasks/<int:task_id>/submission` | [`project_task_submission_self_view`](../../../app.py#L7246) | S; `_project_visible_to_student` | `Project`, `ProjectTask`, `ProjectTaskSubmission` |
| GET `/projects/<code>/tasks/<int:task_id>/export` | [`projects_task_export`](../../../app.py#L7287) | U | `Project`, `ProjectTask` |
| GET `/projects/tasks/<int:task_id>/tutorial.md` | [`project_task_tutorial_download`](../../../app.py#L7308) | `_project_dependencies_met`; `_project_visible_to_student`; H: current_student/current_user | `ProjectTask` |
| GET `/projects/tasks/<int:task_id>/resource` | [`project_task_resource_download`](../../../app.py#L7331) | `_project_dependencies_met`; `_project_visible_to_student`; H: current_student/current_user | `ProjectTask` |
| GET `/projects/submissions/<int:submission_id>/files/<question_id>` | [`project_task_file_download`](../../../app.py#L7353) | `_can_user_review_submission`; `_project_visible_to_student`; `_restricted_review_student_ids`; H: current_student/current_user | `ProjectTaskAttempt`, `ProjectTaskSubmission` |
| GET `/projects/submissions/<int:submission_id>/plots/<question_id>` | [`project_task_plot_download`](../../../app.py#L7395) | `_can_user_review_submission`; `_project_visible_to_student`; `_restricted_review_student_ids`; H: current_student/current_user | `ProjectTaskAttempt`, `ProjectTaskSubmission` |
| POST `/projects/<code>/students/<int:student_id>/reset` | [`project_reset_student_progress`](../../../app.py#L7445) | U; `_can_user_review_student`; `_restricted_review_student_ids`; CSRF | `Grade`, `Project`, `ProjectTaskSubmission`, `Student`; DB write |
| POST `/projects/<code>/submissions/<int:student_id>/tasks/<int:task_id>/validate` | [`projects_submission_task_validate`](../../../app.py#L7466) | U; `_can_user_review_student`; `_restricted_review_student_ids`; CSRF | `Project`, `ProjectTask`, `ProjectTaskSubmission`, `Student`; DB write |
| POST `/projects/<code>/submissions/<int:student_id>/tasks/<int:task_id>/need-rework` | [`projects_submission_task_need_rework`](../../../app.py#L7489) | U; `_can_user_review_student`; `_restricted_review_student_ids`; CSRF | `Project`, `ProjectTask`, `ProjectTaskSubmission`, `Student`; DB write |
| POST `/projects/<code>/submissions/<int:student_id>/tasks/<int:task_id>/reset` | [`projects_submission_task_reset`](../../../app.py#L7508) | U; `_can_user_review_student`; `_restricted_review_student_ids`; CSRF | `Project`, `ProjectTask`, `ProjectTaskSubmission`, `Student`; DB write |
| POST `/api/projects/<code>/tasks/<int:task_id>/log-run` | [`projects_task_log_run`](../../../app.py#L7527) | `_project_deadline_passed_for_student`; `_project_dependencies_met`; `_project_visible_to_student`; H: current_student; CSRF | `Project`, `ProjectTask`, `ProjectTaskSubmission`; DB write |
| GET `/projects/<code>/submissions` | [`projects_submissions_overview`](../../../app.py#L7568) | U; `_apply_review_scope_to_submission_query`; `_apply_review_scope_to_submission_query(ProjectTaskSubmission.query.filter_by(project_id=project.id), user, allowed_student_ids=allowed_student_ids).order_by`; `_apply_review_scope_to_submission_query(ProjectTaskSubmission.query.filter_by(project_id=project.id), user, allowed_student_ids=allowed_student_ids).order_by(ProjectTaskSubmission.last_activity_at.desc()).all`; `_restricted_review_student_ids` | `Project`, `ProjectTaskSubmission` |
| GET `/projects/<code>/submissions/<int:student_id>` | [`projects_student_submissions`](../../../app.py#L7626) | U; `_can_user_review_student`; `_restricted_review_student_ids` | `Project`, `ProjectTaskSubmission`, `Student` |
| GET `/projects/<code>/submissions/<int:student_id>/tasks/<int:task_id>` | [`projects_submission_task_detail`](../../../app.py#L7649) | U; `_can_user_review_student`; `_restricted_review_student_ids` | `Project`, `ProjectTask`, `ProjectTaskAttempt`, `ProjectTaskSubmission`, `Student` |
| GET `/projects/reviews` | [`projects_reviews`](../../../app.py#L7696) | U; `_apply_review_scope_to_student_query`; `_apply_review_scope_to_submission_query`; `_restricted_review_student_ids` | `Project`, `ProjectTaskSubmission`, `Student` |
| GET `/projects/reviews/mine` | [`projects_reviews_mine`](../../../app.py#L7807) | U; `_restricted_review_student_ids` | `ProjectTaskAttempt`, `ProjectTaskSubmission` |
| GET `/projects/reviews/<int:submission_id>` | [`projects_review_detail`](../../../app.py#L7838) | U; `_can_user_review_submission`; `_restricted_review_student_ids` | `ProjectTaskAttempt`, `ProjectTaskSubmission` |
| POST `/projects/reviews/<int:submission_id>` | [`projects_review_decision`](../../../app.py#L7893) | U; `_can_user_review_submission`; `_restricted_review_student_ids`; CSRF | `ProjectTaskAttempt`, `ProjectTaskSubmission`; DB write |
| GET `/mentor/dashboard` | [`mentor_dashboard`](../../../app.py#L7958) | U; `_apply_review_scope_to_submission_query`; `_apply_review_scope_to_submission_query(ProjectTaskSubmission.query.filter_by(status='pending_review'), user, allowed_student_ids=allowed_student_ids).order_by`; `_apply_review_scope_to_submission_query(ProjectTaskSubmission.query.filter_by(status='pending_review'), user, allowed_student_ids=allowed_student_ids).order_by(ProjectTaskSubmission.submitted_at.asc()).all`; `_restricted_review_student_ids`; handler role branch | `ProjectTaskSubmission`, `StudentGroup`, `StudentGroupMembership`, `StudentPrivateNote` |
| GET `/admin/reviews/dashboard` | [`admin_review_dashboard`](../../../app.py#L8043) | U; `_apply_review_scope_to_submission_query`; `_restricted_review_student_ids`; handler role branch | `ProjectTaskAttempt`, `ProjectTaskSubmission`, `Student`, `StudentGroupMembership` |

### Groups and private notes (3)

| Method / route | Handler and source | Explicit access / integrity checks | Data dependencies / writes |
| --- | --- | --- | --- |
| GET/POST `/groups` | [`groups_list`](../../../app.py#L5433) | U; CSRF | `Student`, `StudentGroup`, `StudentGroupMembership`, `StudentGroupReviewer`, `User`; DB write |
| GET/POST `/students/<int:student_id>/notes` | [`student_private_notes`](../../../app.py#L8409) | U; `_can_user_review_student`; `_restricted_review_student_ids`; CSRF | `ProjectTaskSubmission`, `Student`, `StudentPrivateNote`; DB write |
| POST `/students/<int:student_id>/notes/<int:note_id>/delete` | [`student_private_note_delete`](../../../app.py#L8455) | U; `_can_user_manage_private_note`; `_can_user_review_student`; `_restricted_review_student_ids`; CSRF | `Student`, `StudentPrivateNote`; DB write |

### Attendance (3)

| Method / route | Handler and source | Explicit access / integrity checks | Data dependencies / writes |
| --- | --- | --- | --- |
| GET `/attendance` | [`attendance_list`](../../../app.py#L5592) | U; `_is_staff` | `AttendanceSheet`, `StudentGroup` |
| GET/POST `/attendance/new` | [`attendance_new`](../../../app.py#L5740) | U; `_is_staff`; CSRF | `AttendanceEntry`, `AttendanceSheet`, `StudentGroup`; DB write |
| GET/POST `/attendance/sheets/<int:sheet_id>` | [`attendance_sheet`](../../../app.py#L5820) | U; `_is_staff`; CSRF | `AttendanceSheet`; DB write |

### Leaderboards (3)

| Method / route | Handler and source | Explicit access / integrity checks | Data dependencies / writes |
| --- | --- | --- | --- |
| GET/POST `/leaderboards` | [`leaderboards_admin`](../../../app.py#L5888) | U; `_is_staff`; CSRF | `Leaderboard`, `StudentGroup`; DB write |
| GET `/leaderboards/published` | [`leaderboards_public`](../../../app.py#L5999) | H: current_student/current_user | `Leaderboard` |
| GET `/leaderboards/<int:leaderboard_id>` | [`leaderboard_view`](../../../app.py#L6023) | `_is_staff`; H: current_student/current_user | `Leaderboard` |

### Grades (5)

| Method / route | Handler and source | Explicit access / integrity checks | Data dependencies / writes |
| --- | --- | --- | --- |
| GET/POST `/grades` | [`grades_admin`](../../../app.py#L8476) | U; CSRF | helpers/session/templates; DB write |
| POST `/grades/<int:grade_id>/update` | [`grades_update`](../../../app.py#L8522) | U; CSRF | `Grade`; DB write |
| POST `/grades/import` | [`grades_import`](../../../app.py#L8543) | U; CSRF | helpers/session/templates; DB write |
| GET `/grades/export` | [`grades_export`](../../../app.py#L8613) | U | helpers/session/templates |
| GET `/my-grades` | [`student_grades`](../../../app.py#L8665) | S | `Grade` |

### Warnings (6)

| Method / route | Handler and source | Explicit access / integrity checks | Data dependencies / writes |
| --- | --- | --- | --- |
| GET `/warnings` | [`warnings_list`](../../../app.py#L8681) | U; `_apply_review_scope_to_student_query`; `_restricted_review_student_ids` | `Student` |
| GET `/warnings/student/<int:student_id>` | [`warnings_student_detail`](../../../app.py#L8708) | U; `_can_user_review_student`; `_restricted_review_student_ids` | `ExamSubmission`, `ProjectTaskSubmission`, `Student` |
| POST `/warnings/student/<int:student_id>/flag` | [`warnings_flag_student`](../../../app.py#L8733) | U; `_can_user_review_student`; `_restricted_review_student_ids`; CSRF | `Student`; DB write |
| POST `/warnings/student/<int:student_id>/unflag` | [`warnings_unflag_student`](../../../app.py#L8753) | U; `_can_user_review_student`; `_restricted_review_student_ids`; CSRF | `Student`; DB write |
| POST `/warnings/student/<int:student_id>/add` | [`warnings_add_manual`](../../../app.py#L8771) | U; `_can_user_review_student`; `_restricted_review_student_ids`; CSRF | `Student`; DB write |
| POST `/warnings/student/<int:student_id>/clear` | [`warnings_clear_all`](../../../app.py#L8795) | U; `_can_user_review_student`; `_restricted_review_student_ids`; CSRF | `Student`; DB write |

## 4. Behavioral workflow audit and product decisions

All legacy workflows lack first-class Course/CourseOffering/Enrollment roots. Group, collection and free-text section are not substitutes. The state machines below are verified from handler assignments/guards; database states are generally strings without CHECK constraints. Security issues are static findings or risks, not demonstrated production exploits.

| Workflow / state machine | Writes and scope enforcement | Integrity/security observations | Decision |
| --- | --- | --- | --- |
| Accounts: seeded -> first_login -> password changed; staff/student sessions mutually cleared | `manage.py seed_students/seed_users` upserts by email, replaces passwords and sets first_login. `login/password_new` write last_login/hash/flags; decorators resolve separate identities. | No course enrollment. First-login redirect is not a global guard on every route. Seed scripts print generated credentials. Persistent cookie setter exists but has no caller. | **Redesign** around immutable Holon ID and local course assignments; **remove** local password/login and legacy sessions from the new service. |
| Exam authoring: open/closed flag + starts_at/ends_at + optional password | Generic U handles mutable questions/settings, availability/password changes; no course/creator permission. `Exam.is_available` uses UTC-naive timestamps. | Editing definition after work begins can alter the grading contract. `datetime-local` is treated as UTC, not browser timezone. | **Retain** time windows/access controls; **redesign** immutable versions, releases and timezone-aware accommodations. |
| Exam work: in_progress -> submitted; optional submitted -> reset in_progress | `exam_take` creates one row, merges cookie draft and persisted answers, navigates/saves, grades on submit or request-observed expiry. Unique(exam,student); current student determines owner. | ALLOW_MULTI_ATTEMPTS resets answers/logs/grade/times in the same row, losing previous attempt representation. No durable background expiry when no request returns. Cookie drafts are signed, not encrypted, and can exceed cookie limits. | **Redesign** independent numbered attempts, server drafts, atomic freeze, durable timeout finalization. |
| Browser runs: idle -> Pyodide load -> local execution -> optional log POST | `static/exams.js` executes samples/custom inputs and plots on device; log-run handlers append client-provided samples to run_logs. | Browser results are untrusted logs. Browser runner comparison logic duplicates backend logic. Pyodide is not private authoritative grading. | **Retain** practice-only browser feedback; version comparison semantics and separate evidence type. |
| Backend runs: request -> child process -> results/timeout | `_run_code_tests_backend` forks child, supplies restricted builtins/imports, signal and batch timeout; `_grade_exam_submission` calls it for final code scoring. | Same host/environment; no OS sandbox or memory quotas. Public run-code endpoints honor ENABLE_BACKEND_CODE_RUNS, but final grading calls runner regardless. Handler holds request capacity; child process queue/timeout has operational failure ambiguity. | **Remove** source execution from web/Worker; **redesign** reusable isolated Judge boundary. |
| Project authoring: mutable project/tasks, active flag, dependencies, assignments | Generic U handles create/edit/delete/import/publish/reorder/points/groups. `_project_visible_to_student` defaults visible when no assignments; prerequisites require accepted work. | No version freeze; prerequisite add checks self/duplicate but not graph cycles; task/project pairing not composite constrained; points keyed by project title. | **Retain** projects/instruction/concept work; **redesign** versions, release audiences, acyclic sequencing and grade source IDs. |
| Tutorial task: page opened -> accepted | `project_task_take` calls `_complete_tutorial_task` and possibly awards points on GET before deadline. | Viewing is conflated with completion and can mutate grades through GET; no proof of understanding. | **Redesign** explicit acknowledgement with unscored participation evidence; assessed understanding uses questions. |
| Assessment task: in_progress -> pending_review / accepted / rejected / submitted; rejected -> retry after cooldown | Own learner, project visibility/dependencies/deadline checks. Final submit copies answers/run/grading into ProjectTaskAttempt. Task auto-grade/full-score controls branch; files/plots need manual review. | Attempt snapshots preserve more history than exams, but review/reset/delete can mutate or erase them. MAX(attempt_number)+1 is not locked; unique constraint can detect races but handler lacks a complete concurrency protocol. | **Retain** history/retries/manual review; **redesign** immutable snapshots and serialized numbering. |
| Review: pending/submitted/rejected -> accepted/rejected; historical attempt decisions | `_restricted_review_student_ids` restricts only mentor role via reviewer groups; queries and download/detail helpers apply that scope. Decisions update attempt notes/status/reviewer and latest current row, then award grade. | Many other U pages (grades/groups/exam authoring/export) remain unrestricted for mentors. `admin_review_dashboard` excludes mentor, not strictly admin. Group-management privileges can widen review scope. | **Redesign** explicit per-course/section/group actions, append-only decisions and no self-review. |
| Reset progress / delete task/project | Staff + some mentor scope checks; `project_reset_student_progress` deletes current submissions/attempts and title-derived grades; task reset deletes submission. | Academic history can cascade away. `_clear_task_draft` on staff reset clears the acting staff session, not necessarily the learner's cookie draft. Filesystem cleanup is not one atomic cascade with rows. | **Remove** destructive academic reset; use explicit void/replacement and retention/archive policy. |
| Groups: create -> add/remove membership/reviewer -> delete | Any U can edit global group population/reviewers; join pair unique constraints, no temporal membership history. | No course boundaries or enrollment validation. Removing/deleting group changes visibility/review access; duplicate input IDs can reach DB uniqueness errors. | **Redesign** offering-scoped groups, valid Enrollment FKs and revocable temporal mentor grants. |
| Forms: derived open until closes_at -> closed; repeated responses | Student + open/time + CSRF for response; append each payload. SurveyJS local assets render schema. Staff results/global QR share paths. | Form.is_open is a read-only property; forms_open/close assign it and conflict with model. No payload-to-schema validation is established by just accepting JSON. | **Defer** generic survey features; **retain/redesign** scoped course feedback and conceptual assessment grammar. |
| Attendance: sheet created -> entries edited | _is_staff builds group/all-student roster and entries; unique(sheet,student). | Global groups, date/title instead of offering/Section/Session; no explicit offering membership or audited correction chain. | **Defer implementation**, **redesign now** to scoped sessions and historical enrollment. |
| Spotlight: picked -> running -> completed; picked/running -> skipped | U + CSRF; completed increments StudentStats/global round marker. `_eligible_students` selects candidates; section is a free-text filter. | Skip can overwrite a terminal status; completion/stat side effects do not have a dedicated immutable participation event. | **Defer** timer UI; **retain** offering/session-scoped participation record concept. |
| Grades: create/import -> edit; project completion auto-award | Generic U creates/updates/imports/exports global student ledger; learner view filters own student. Imports may resolve names; export defaults to latest 200 unless filters are present. | No mentor scope, release ID, unique project award or adjustment audit. Title edits/collisions/racing awards can alter meaning; float scores have no typed finite/score CHECK constraints. Limited export is not a complete archival extract. | **Redesign** offering gradebook, immutable source provenance and append-only adjustment trail. |
| Leaderboards: draft -> published/unpublished -> delete | _is_staff creates metric/group params; authenticated viewers can read published boards and computed total_points/projects_done/logtime. | No required membership in target group to view. Heartbeats are activity, not attention; scores are global across all coursework. | **Defer** rankings; **remove** attention/mastery inference and global academic aggregation. |
| Activity: request/ping -> update interval; gap >10min -> new session | Student hook throttles updates to 60s; base.html heartbeat every 5min; StudentLogSession interval aggregates. Online list uses configurable recent cutoff. | No offering/section. Open tabs/idle heartbeat inflate attention interpretation; request hook precedes restoration hook, so restoration need not update activity until later request. | **Redesign** minimal scoped telemetry with short approved retention; never grading or mastery evidence. |
| Announcements: authored -> recipient deliveries -> seen | _is_staff selects all/group current students; explicit delivery rows; own learner IDs checked when marking seen. Context processor loads unread messages. | Mentor is included in _is_staff and can target global population; no offering root. In-app only; no outbound email integration. | **Retain/redesign** course/section recipients, snapshot distribution and explicit read tracking. |
| Blog: draft/published -> edit/delete; comments append | Published list/detail are public; staff author/edit; authenticated students/staff comment; staff FK nullable for student comment. | Public content has no course audience; separate account author identities; delete cascades comments. | **Defer** discussion/blog product; **retain** instructional content as versioned resources if relevant. |
| Uploads: choose -> validate -> disk save -> JSON metadata -> replace/download | `_save_task_upload`, `_save_task_resource`, `_save_plot_artifact_upload`, `_safe_upload_path`; learner ownership and staff mentor scope on submission downloads; tutorial/resource downloads enforce learner project gates. | UUID filenames/path checks; 5MB task,10MB resource,3MB plot caps. Generic upload size checks rely on seekable streams; no global request cap found. Plot header/dimension checks are not a full safe decoder. DB commit and filesystem operations are separate; replacement/deletion can orphan or invalidate historical references. | **Redesign** private owned artifacts, hash/manifests, quota/quarantine, immutable references and staged cleanup. |
| Plot preview/cache -> form artifact upload -> saved answer | IndexedDB `chalk_and_choice_plot_artifacts` retains blob/code snapshot by namespace; browser prepares PNG on navigation/submit; server checks metadata/code consistency and stores relative artifact. | Browser cached preview is not persisted authoritative work; stale/missing artifacts and code snapshot disagreement require explicit handling. | **Retain** plotting with versioned rubric and artifact provenance, not screenshot-only correctness. |
| Task/project import/export | `_normalize_exam_questions` and `_import_project_tasks_from_config` normalize JSON; PROJECT_TASKS_SCHEMA provides examples; exports JSON and tutorial Markdown, resource metadata says file not included. | Normalization is application-specific, not schema.js. Import appends mutable tasks; files are not carried by metadata-only export. Generic U can export authored answers/tests. | **Redesign** versioned typed content bundles, private-marking channel and reconciliation manifests. |
| Warning heuristics: submit -> add JSON warning -> flag at 3; review/manual clear | Speed <60s, IP change, similarity threshold 0.90 and large string (>500 chars, >20 lines); warning views and actions mostly apply mentor scope. | Similarity/large answer are heuristics, not proof; no clipboard telemetry. Mutable JSON can lose/clear historical signals; auto-flag stigmatizes without an adjudication model. | **Remove** automatic misconduct/cheater labeling from v1. Archive existing signals under restricted policy; future integrity-case workflow needs separate approval. |
| Schema startup/migration | `create_app` calls create_all and 3 ALTER helpers (collection/deadline/task kind); script adds log sessions/leaderboard params; Render mounts SQLite/uploads persistent disk. | create_all is not general migration; compatibility helpers swallow errors. Route registration is on global app, not factory-returned instances. No versioned migration history/CI suite found. | **Redesign** clean Django migrations and explicit one-shot least-privileged DB bootstrap; never run the legacy app to extract data. |

## 5. Retain/redesign/defer/remove boundary

**Forward-looking correction, WP00-AM01:** retain the computing teaching capabilities: code plus conceptual questions, numerical/structured answers, plots/files, instructional material, immutable attempts, manual reviews, prerequisites, scoped grades and transparent local outcomes. Redesign identity, courses/enrollments, release/version ownership, permissions, storage and grading orchestration from the foundation. Native outcomes/criterion reporting belong to later authoring/feedback WPs, not a mandatory WP01 evidence subsystem. Defer generic surveys, blog/discussion, timers/rankings and elaborate telemetry until the core course-aware flow is verified. Remove local credentials/sessions, unisolated code execution, destructive resets, title-as-grade-identity and automatic misconduct/mastery conclusions. A removed feature does **not** authorize erasing its historical records; [DATA_DISPOSITION.md](DATA_DISPOSITION.md) accounts for every model.

## 6. Missing inspections before implementation/integration

**WP00-AM01 correction:** these are actual Holon and cutover gates. Earlier external-pedagogy integration inspection requirements are withdrawn; historical source inspections in sections 1–4 remain unchanged.

- Current `holon-worker/README.md`, `shared/holon_tasks/registry.py`, Django adapter models/receipts/outbox/schedule APIs, worker dispatch and package version; exact installed contracts and queue consumers.
- Current `auth/SERVICE_MANAGEMENT.md`, owner registry, provisioning handlers, admin SSO and portal paths, central role enforcement and token rollout configuration.
- Actual route registry, public ingress allowlist/internal-route exclusion, network policies, role/database bootstrap mechanisms and deployment image revisions.
- A future authorized sanitized extraction: actual schema/row totals/orphans/attachments/course attribution. No database was opened in WP00.

These gaps do not invalidate the verified legacy inventory. They are integration/release gates with recommended defaults in the design documents, not fabricated implementation facts.

## 7. Amendment boundary

**LST-inspired native features, no LST integration or compatibility target.** The LST code inspections/fingerprints above are preserved historical audit evidence, not active architecture requirements. No additional inspection of that source, compatibility adapter or external pedagogical contract is required for WP01. See [NATIVE_PEDAGOGY.md](NATIVE_PEDAGOGY.md) and [WP00_AM01_CHANGELOG.md](WP00_AM01_CHANGELOG.md); the model/route catalogs and verified source-level findings were not rewritten.
