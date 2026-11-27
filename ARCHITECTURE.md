# Chalk and Choice — Architecture Report

**Report date:** 25 November 2026  
**Scope:** Static review of the application source and deployment configuration in this repository. Runtime behavior, production configuration, and load capacity were not tested for this report.

## 1. Application overview

Chalk and Choice is a classroom management portal, branded **SASE COMP101** in its interface. It combines surveys, timed exams, project assignments, Python exercises, submission reviews, grades, attendance, announcements, classroom participation, and leaderboards.

The application is a **Flask monolith**: one Python web application handles HTML pages, JSON endpoints, authentication, business rules, database operations, file downloads, and backend code execution. Jinja templates provide the page structure, with JavaScript adding interactive assessment tools. There is no separate frontend application or independently deployed API service in the repository.

The reviewed code contains 107 explicitly decorated route handlers, 28 SQLAlchemy model classes, and 55 HTML templates. Most backend behavior resides in the 8,842-line [app.py](app.py).

## 2. System structure

```mermaid
flowchart TB
    Browser["Browser: students and staff"]
    CDN["jsDelivr: MathJax, Monaco, Pyodide and Python packages"]
    UI["Jinja pages and static JavaScript"]
    Web["Waitress / Flask application"]
    Logic["Routes, authorization, grading and classroom workflows"]
    ORM["Flask-SQLAlchemy models"]
    DB[("SQLite by default")]
    Files[("Uploads and plot artifacts")]
    Runner["Child Python process for code tests"]

    Browser -->|HTTP requests| Web
    Web --> UI
    UI -->|HTML, CSS and JavaScript| Browser
    Browser -->|Load browser libraries| CDN
    Web --> Logic
    Logic --> ORM
    ORM --> DB
    Logic --> Files
    Logic -->|Synchronous execution request| Runner
    Runner -->|Results through process queue| Logic
```

These are logical responsibilities within the existing application, rather than separate backend services. Browser code execution through Pyodide happens on the student's device; backend execution happens in a child process on the web server.

### Repository map

| Location | Responsibility |
| --- | --- |
| [app.py](app.py) | Configuration, app initialization, route registration, authorization, grading, code execution, uploads, import/export, and reporting helpers. |
| [models.py](models.py) | Database extension, relational models, relationships, constraints, password helpers, and JSON serialization. |
| [templates/](templates/) | Server-rendered pages and some page-specific JavaScript. |
| [templates/base.html](templates/base.html) | Shared styling, navigation, MathJax configuration, announcement modal, and student heartbeat. |
| [templates/exams_take.html](templates/exams_take.html) | Shared assessment interface for exams and project assessment tasks. |
| [static/exams.js](static/exams.js) | Question authoring, assessment interactions, Monaco editing, Pyodide execution, and plot artifact caching. |
| [static/survey/](static/survey/) | Locally bundled SurveyJS scripts and stylesheet. |
| [manage.py](manage.py) | Student and staff account seeding from JSON files. |
| [scripts/migrate_add_logtime_sessions.py](scripts/migrate_add_logtime_sessions.py) | Manual SQLite migration for activity sessions and leaderboard parameters. |
| [requirements.txt](requirements.txt) | Pinned Python dependencies. |
| [Procfile](Procfile), [render.yaml](render.yaml) | Waitress startup and Render service/persistent disk configuration. |
| [schema.js](schema.js) | DBML-style schema description that differs from the implemented ORM schema; it is not executable JavaScript or the runtime database definition. |

## 3. Backend organization and lifecycle

### Initialization

At module import, `app.py` reads environment configuration, constructs shared helpers and assessment import metadata, and calls `create_app()`. The factory creates a Flask instance, sets session and database configuration, initializes SQLAlchemy, calls `db.create_all()`, and runs three compatibility helpers for project columns.

The module then registers routes, template filters, a context processor, and request hooks against the global `app`. Waitress imports this instance through `app:app`.

Although a factory exists, route registration is outside it. A separate call to `create_app()` returns a database-configured application without the global instance's route registrations. This distinction matters when introducing application tests or multiple app configurations. `manage.py` calls the factory for database work and does not need those routes.

### Request handling

The usual request path is:

1. Flask request hooks update activity for a student already in the session and attempt student restoration from an optional signed cookie.
2. A route decorator or checks inside the handler resolve the account and apply access rules.
3. The handler reads form fields, JSON, query parameters, or multipart uploads.
4. Helpers apply workflow rules, query models, and modify database records or files.
5. The handler commits changes and returns a Jinja page, redirect, JSON response, or file.

Routes call SQLAlchemy directly. There is no separate service layer or repository abstraction. Grading and code execution also run within the lifecycle of the HTTP request; the child process does not make the operation an asynchronous background job.

### Main functional areas

| Area | Representative routes | Main behavior |
| --- | --- | --- |
| Accounts | `/login`, `/password/new`, `/dashboard` | Shared login, first-login password change flow, and role-based landing pages. |
| Forms | `/forms`, `/f/<code>`, `/api/forms/<code>/responses` | Survey creation, QR sharing, student responses, and results. |
| Exams | `/exams`, `/exam/<code>`, `/api/exams/<code>/run-code` | Authoring, availability windows, password gates, timed submissions, grading, and run logs. |
| Projects | `/projects`, `/student/projects`, `/projects/<code>/task/<int:task_id>` | Task authoring, tutorials, group assignment, prerequisites, deadlines, and submissions. |
| Reviews | `/projects/reviews`, `/mentor/dashboard`, `/admin/reviews/dashboard` | Submission decisions, attempt history, mentor scope, and review analytics. |
| Grades | `/grades`, `/grades/import`, `/grades/export`, `/my-grades` | Grade entry, search, CSV/JSON interchange, and student views. |
| Classroom administration | `/groups`, `/attendance`, `/spotlight` | Group membership, attendance sheets, and timed student interventions. |
| Communication | `/blog`, `/announcements` | Posts, comments, targeted announcements, and read tracking. |
| Activity and oversight | `/students/online`, `/warnings`, `/leaderboards` | Online activity, submission warnings, student flags, and published rankings. |

## 4. Identity, authorization, and content handling

Staff and students use separate tables: `User` and `Student`. Login checks staff accounts first, then students. Passwords use Werkzeug hash/check helpers. Successful first login redirects to password selection; that flow stores a `must_change_pw` marker in the session.

Authentication uses Flask's default signed cookie session, named `classvote_session`, with `SameSite=Lax` and a configured permanent-session lifetime of 30 days. Session data includes account identifiers, exam access grants, CSRF state, and assessment drafts. Signed session contents are client-held and are not encrypted.

`require_user()` requires a staff account and can optionally enforce an exact role. `require_student()` requires a student account. Additional checks inside handlers enforce particular restrictions. The code recognizes `admin`, `instructor`, `mentor`, and, in the staff helper, `staff`. Mentor review access is limited through assigned groups; private note ownership adds another restriction for mentors. Many management handlers use only `require_user()`, so an administrative page name does not by itself establish admin-only access.

The code also implements an optional signed `cv_student` restoration cookie. Its setter assigns a one-year browser lifetime and `HttpOnly`, but the inspected application contains no call to that setter. It should therefore be described as available restoration support, rather than an active login feature.

CSRF protection is implemented through HMAC tokens checked in handlers, using a form field or the `X-CSRF` header. It is not a global CSRF middleware. Markdown is rendered through Python Markdown and sanitized with Bleach when available, with fallback rendering helpers. Math content is handled separately and displayed by MathJax.

Sources: [app.py](app.py) — `login`, `password_new`, `require_user`, `require_student`, `_restricted_review_student_ids`, `_can_user_manage_private_note`, CSRF helpers, and Markdown helpers; [models.py](models.py) — account models.

## 5. Persistence and domain model

### Storage approach

The default database is SQLite at the absolute path derived from `CLASSVOTE_DB`. `DATABASE_URL`, when set, takes precedence as the SQLAlchemy URI. An alternative database would need its driver installed and compatibility verified; the supplied deployment configuration uses SQLite.

Structured records use relational tables and foreign keys. Flexible assessment content uses `JSONText`, a custom SQLAlchemy type that serializes Python values into a `TEXT` column. Question definitions, submitted answers, run logs, grading details, and several settings therefore live inside JSON documents rather than separate relational tables.

### Model groups

| Domain | Models | Relationship or purpose |
| --- | --- | --- |
| Accounts and groups | `User`, `Student`, `StudentGroup`, `StudentGroupMembership`, `StudentGroupReviewer`, `StudentPrivateNote` | Students join groups; staff reviewers are assigned to groups; notes link staff authors to students. |
| Forms | `Form`, `FormResponse` | A form stores its survey schema and has multiple student responses. |
| Exams | `Exam`, `ExamSubmission` | An exam stores questions/settings; each student has at most one submission row per exam. |
| Projects | `Project`, `ProjectDeadlineOverride`, `ProjectGroupAssignment`, `ProjectDependency`, `ProjectTask` | Projects contain ordered tasks, group targeting, prerequisite projects, and student-specific deadline overrides. |
| Project work | `ProjectTaskSubmission`, `ProjectTaskAttempt` | One current submission per task/student; separate numbered attempts preserve submitted answers and review history. |
| Participation and activity | `StudentStats`, `Intervention`, `StudentLogSession` | Speaking-round counters, timed interventions, and activity intervals. |
| Attendance | `AttendanceSheet`, `AttendanceEntry` | A sheet contains per-student attendance records. |
| Communication | `Announcement`, `AnnouncementDelivery`, `BlogPost`, `BlogComment` | Announcements have per-student delivery/read records; posts have comments. |
| Results | `Grade`, `Leaderboard` | Grades store assignment scores; leaderboard definitions select a metric and optional group/parameters. |

```mermaid
erDiagram
    STUDENT ||--o{ STUDENT_GROUP_MEMBERSHIP : joins
    STUDENT_GROUP ||--o{ STUDENT_GROUP_MEMBERSHIP : contains
    USER ||--o{ STUDENT_GROUP_REVIEWER : assigned
    STUDENT_GROUP ||--o{ STUDENT_GROUP_REVIEWER : reviewed_by
    PROJECT ||--o{ PROJECT_TASK : contains
    PROJECT ||--o{ PROJECT_GROUP_ASSIGNMENT : targets
    STUDENT_GROUP o|--o{ PROJECT_GROUP_ASSIGNMENT : receives
    PROJECT_TASK ||--o{ PROJECT_TASK_SUBMISSION : receives
    STUDENT o|--o{ PROJECT_TASK_SUBMISSION : submits
    PROJECT_TASK_SUBMISSION ||--o{ PROJECT_TASK_ATTEMPT : records
    USER o|--o{ PROJECT_TASK_ATTEMPT : reviews
    EXAM ||--o{ EXAM_SUBMISSION : receives
    STUDENT o|--o{ EXAM_SUBMISSION : takes
    STUDENT ||--o{ GRADE : earns
    ANNOUNCEMENT ||--o{ ANNOUNCEMENT_DELIVERY : delivers
    STUDENT ||--o{ ANNOUNCEMENT_DELIVERY : receives
```

This diagram shows a subset of the ORM relationships. Optional student/reviewer links reflect nullable foreign keys in submission and attempt models.

Composite uniqueness constraints protect membership pairs, reviewer assignments, attendance sheet/student pairs, announcement/student deliveries, exam/student submissions, task/student submissions, and submission/attempt numbers. Several records also retain student names as snapshots. ORM relationships define cascading deletion for many dependent objects; database-level foreign key enforcement remains a database configuration concern.

`schema.js` describes different entities, including cohorts, quests, learning outcomes, and normalized test cases. Those entities are not the current ORM implementation. [models.py](models.py) is the source of truth for this report.

## 6. Assessment and review workflows

### Forms

Staff create a form with a SurveyJS schema. An authenticated student visits `/f/<code>`, where locally bundled SurveyJS renders it. Completion posts JSON with a CSRF header to the form response endpoint. Each accepted response creates a new `FormResponse`; repeated submissions are retained as separate records. QR endpoints generate links to the form.

Form availability is currently derived from `closes_at` by the read-only `Form.is_open` property. The open/close handlers assign to `is_open`, which does not have a setter in the model. This is an implementation inconsistency in those controls, rather than an independently persisted open/closed flag.

### Exams

1. Resolve the exam and authenticated student, or a staff preview.
2. If required, verify an access password and record the access grant in the session.
3. Create or retrieve the student's single `ExamSubmission` row.
4. Render one question at a time through `exams_take.html`. Navigation stores drafts in the session and persists merged answers to the submission.
5. On submission or an expired-duration check, grade answers on the server, record results, run warning heuristics, and mark the submission `submitted`.

The browser displays a countdown and attempts automatic submission. The server also checks elapsed duration when the exam handler is invoked. There is no background scheduler that finalizes an untouched expired attempt. With `ALLOW_MULTI_ATTEMPTS=1`, an already submitted row is reset for another attempt; exams do not have a separate attempt-history model like project tasks.

### Projects and tasks

Project access depends on group visibility, prerequisite completion, and effective deadlines, including per-student overrides. Assessment tasks reuse the exam interface and grading engine. A tutorial task has a separate reading interface and is automatically marked accepted when opened before its effective deadline.

For assessment tasks, submission can lead to:

| Resulting status | Trigger |
| --- | --- |
| `pending_review` | The task requires review, or grading identifies a file/plot answer requiring manual review. |
| `accepted` | Auto-grading is enabled, there are positive available points, and the full score is earned. |
| `rejected` | Auto-grading is enabled with positive available points, and the score is below the maximum. |
| `submitted` | Neither the manual-review branch nor the scored auto-grading branch applies. |

Each assessment submission creates a `ProjectTaskAttempt` snapshot. Review decisions record status, notes, reviewer, and review time. When reviewing a specific historical attempt, the current submission is updated only if it is the latest attempt. Rejected work can be retried subject to the configured cooldown and deadline.

Project completion counts accepted required tasks, with an optional required-task threshold. Completion can award a `Grade` using an assignment label derived from the project title; an existing grade with that label prevents another automatic award.

Sources: [app.py](app.py) — `form_submit`, `exam_take`, `project_task_take`, `projects_review_decision`, `_project_completed`, and `_award_project_points_if_needed`.

## 7. Python execution and grading

The assessment system has two execution paths with different purposes:

| Path | Implementation | Purpose |
| --- | --- | --- |
| Browser execution | Pyodide 0.24.1, NumPy, and Matplotlib in `static/exams.js` | Interactive sample runs, custom input, and plot previews. Sample results can be posted to a run-log endpoint. |
| Server execution | `_run_code_tests_backend()` and a multiprocessing child | Authoritative code grading and explicit backend run-code APIs, including hidden tests. |

The current frontend sample-run buttons invoke Pyodide directly; they do not call the backend run-code endpoints. Final code grading runs server-side from the submitted code and stored test definitions, rather than trusting browser-reported outcomes.

The backend supports script, function, and class modes, with exact, whitespace-related, and numerical-tolerance comparison settings. It supplies restricted builtins and permits imports rooted at `collections`, `numpy`, `matplotlib`, and `math`. Per-step timers and an overall parent-process timeout constrain execution duration. Results return through a multiprocessing queue; overlong workers are terminated.

Backend run-code responses separate visible and hidden results, withholding hidden inputs, expected outputs, and detailed errors. This filtering describes those API responses, rather than a complete audit of all possible test-data exposure.

The child process shares the web server's operating environment. Restricted Python builtins and process timeouts do not establish an operating-system sandbox; there is no dedicated execution container, privilege boundary, or configured memory quota in this implementation. The runner prefers the `fork` multiprocessing context and uses Unix signal timers when available, so portability needs specific validation.

`ENABLE_BACKEND_CODE_RUNS` gates the explicit run-code APIs and some supplementary history generation. It does **not** disable the backend runner called directly by `_grade_exam_submission()` for code grading.

## 8. Files, browser state, and activity

### Uploads and plots

Files are stored under `UPLOAD_ROOT`, with metadata and relative paths in database JSON fields. Student task uploads are organized by project, task, submission, and question. Instructor resources and plot PNGs use separate directory trees. Downloads go through Flask handlers with access checks.

Student task uploads default to `.zip` and are capped at 5 MB; question settings can narrow the accepted extensions and size. Task resources have a 10 MB limit. Plot artifacts have a 3 MB limit and PNG header/dimension checks. Filenames are sanitized, generated names include UUIDs, and download paths are checked against the upload root.

Plot previews are cached in browser IndexedDB under `chalk_and_choice_plot_artifacts`. The frontend tracks the code snapshot associated with a plot and attaches artifacts during form submission. The server stores artifact metadata alongside the answer. Browser cache and server storage therefore have distinct roles: a local preview is not itself a persisted submission artifact.

Database transactions and filesystem writes are separate operations. Backups and recovery need to preserve both the database and upload tree consistently.

### Activity, announcements, and warnings

Authenticated student pages send a heartbeat every five minutes. Requests also update activity, throttled to once per minute by the general activity hook. A gap exceeding ten minutes starts a new `StudentLogSession`. Log-time rankings derive activity intervals from these records; they measure observed requests/heartbeats rather than verified attention.

Announcements create a delivery row for each student selected at creation time. The shared template shows unread deliveries, and an explicit action records `seen_at`. This is in-app delivery; no outbound email or messaging service is configured.

Submission warning heuristics inspect completion speed, IP changes, code similarity, and unusually large answer blocks. Warnings live in `Student.warnings_json`, with separate flag fields. These are review signals; the large-answer heuristic does not observe actual clipboard events.

## 9. Configuration and deployment

### Environment variables

| Variable | Default or behavior | Use |
| --- | --- | --- |
| `APP_SECRET` | Random value generated at module import if absent | Session, CSRF, and restoration-cookie signing. Use a stable value across restarts/instances to retain signing continuity. |
| `CLASSVOTE_DB` | `classvote.db`, resolved to an absolute path | SQLite file path when `DATABASE_URL` is absent. |
| `DATABASE_URL` | Unset | Overrides the complete SQLAlchemy database URI. |
| `UPLOAD_ROOT` | `uploads/` beside `app.py` | Server-side file storage. |
| `CLASSVOTE_SHARE_HOST` | Unset | Optional QR-link host override. |
| `ALLOW_MULTI_ATTEMPTS` | `0` | Enables exam submission-row reuse for subsequent attempts. |
| `ENABLE_BACKEND_CODE_RUNS` | `1` | Controls explicit backend run-code endpoints; see the grading distinction above. |
| `CODE_RUN_TIME_LIMIT_SEC` | `3.0` | Per-step backend execution time limit; also contributes to the overall batch limit. |
| `PORT` | `5000` fallback in `Procfile` | Waitress listen port; Render supplies this variable. |

`python-dotenv` is listed as a dependency, but the inspected entry points do not explicitly call `load_dotenv()`. Environment loading therefore depends on the chosen launch mechanism.

### Supplied hosting configuration

[render.yaml](render.yaml) defines one Python web service on the starter plan, installs `requirements.txt`, and starts Waitress with `app:app`. A 2 GB persistent disk is mounted at `/var/data`; the database is configured at `/var/data/classvote.db` and uploads at `/var/data/uploads`. Render generates `APP_SECRET` for this configuration.

[Procfile](Procfile) provides a similar Waitress startup command. Local development runs through `python app.py --host 127.0.0.1 --port 5000` and Flask's development server. The repository does not pin a Python runtime version.

The declared storage layout suits a single application instance. Multiple independent instances would require a shared database, shared artifact storage, stable signing configuration, and revised execution-capacity controls. The repository does not define Redis, a task queue, scheduled workers, object storage, or a frontend build pipeline.

### Schema changes and account administration

`db.create_all()` creates missing tables; it does not generally migrate existing tables. Startup compatibility helpers add only selected project columns and suppress migration exceptions. The separate migration script handles activity sessions and leaderboard parameters specifically for SQLite. No versioned Alembic/Flask-Migrate migration history is present.

`manage.py seed-students <json_path>` and `manage.py seed-users <json_path>` create or update accounts, set first-login status, and print seeded credentials. These are administrative scripts, not public signup endpoints.

## 10. Architectural assessment

The design keeps deployment compact and reuses substantial functionality across exams and project tasks. Relational constraints cover several important identity pairs, while project attempt snapshots preserve review history. Keeping authoritative grading on the server separates final scoring from browser sample feedback.

The following constraints follow from the reviewed source. Suggested changes are future work, not features already implemented.

| Current constraint | Architectural implication | Suggested direction |
| --- | --- | --- |
| Routes, domain rules, and infrastructure helpers share a large `app.py`; some helpers are defined twice. | Changes cross many concerns, and import order affects which helper definition is used. | Extract domain modules and Flask blueprints; register them through the app factory. |
| Code execution runs synchronously in child processes under the web server's environment. | Grading consumes request capacity and lacks a separate OS isolation boundary. | Introduce isolated execution workers with explicit resource limits and concurrency control. |
| SQLite and artifacts reside on one local persistent disk. | Write concurrency, disk capacity, and host recovery constrain growth. | Measure expected load; adopt a shared relational database and object storage when needed. |
| Drafts and access state use Flask cookie sessions. | Large answers can approach browser cookie limits; signing-key continuity affects session persistence. | Persist substantial drafts server-side and keep cookie state small. |
| Schema evolution combines `create_all()`, startup patches, and a manual SQLite script. | Existing installations can drift, and suppressed errors can hide incomplete upgrades. | Adopt versioned migrations and explicit migration failure reporting. |
| Form open/close handlers conflict with a read-only model property. | The intended availability controls are inconsistent with persistence. | Choose a writable availability model and align handlers with it. |
| Browser and backend runners implement overlapping comparison logic. | Execution behavior can diverge as either implementation changes. | Maintain shared behavioral fixtures for execution modes, comparisons, and limits. |
| Management authorization is distributed across decorators and handlers. | Role labels alone do not explain effective permissions. | Define and verify an explicit role/permission matrix. |

No automated test suite or CI workflow was found in the inspected repository. The report's counts and relationships were checked against source structure; application correctness, security, browser compatibility, and performance were not validated by execution.

## 11. Source guide

| Topic | Starting points |
| --- | --- |
| Startup and configuration | [app.py](app.py): module constants, `create_app`, global `app`; [render.yaml](render.yaml); [Procfile](Procfile). |
| Database implementation | [models.py](models.py): `JSONText` and all `db.Model` classes. |
| Authentication and permissions | [app.py](app.py): account helpers, decorators, login handlers, review scope helpers. |
| Assessment lifecycle | [app.py](app.py): `exam_take`, `project_task_take`, `_grade_exam_submission`, `projects_review_decision`. |
| Python execution | [app.py](app.py): `safe_env`, `_run_code_tests_worker`, `_run_code_tests_backend`; [static/exams.js](static/exams.js): `setupExamRunner`. |
| Browser presentation | [templates/base.html](templates/base.html), [templates/exams_take.html](templates/exams_take.html), [templates/form_render.html](templates/form_render.html). |
| Files and plots | [app.py](app.py): upload helpers and download handlers; [static/exams.js](static/exams.js): IndexedDB artifact helpers. |
| Operations | [manage.py](manage.py), [scripts/migrate_add_logtime_sessions.py](scripts/migrate_add_logtime_sessions.py), [requirements.txt](requirements.txt). |
