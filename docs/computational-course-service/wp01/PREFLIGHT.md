# WP01 preflight and start matrix

Date: 25 November 2026. This was recorded before application source changes.

The supplied WP01 instruction authorizes an independent local implementation and an explicit operator bootstrap. Working names remain provisional; no production route or portal owner is registered by this work. WP00-AM01 governs: native teaching ideas only, with no external pedagogy integration or outcome tables in WP01.

| Input / interface | Verified location / revision | WP01 decision |
| --- | --- | --- |
| Legacy source | `/home/jalal/Documents/chalkndchoice`, HEAD `1c0225f1eb5232d7e325cbdf610bfc0d8b17a6e2` | Preserve Flask, existing docs, records and deployment files. New independently deployable source under `computorium/`. |
| Applicable instructions | No AGENTS.md in the workspace or its ancestor chain; no applicable root instructions in the inspected platform path | Follow supplied WP01, amended WP00 and policy v2.0. No delegation instruction. |
| Approved design inputs | `docs/computational-course-service/wp00/` — TARGET_DOMAIN, TARGET_ERD, PERMISSIONS, DECISIONS_AND_RISKS, IMPLEMENTATION_PLAN, NATIVE_PEDAGOGY, WP00_AM01_CHANGELOG | Foundation subset only. No assessments, outcomes, Judge/Worker, cohorts, artifacts or classroom modules. |
| Governing policy | Workspace `HOLON_SERVICE_INTEGRATION_POLICY.md`, v2.0 (23 October 2026) | Native application prefixes, central cookie identity, one effective service role, private provisioning, scoped queries and explicit database initialization. |
| Current platform checkout | `/home/jalal/Documents/SASE_INTRA`, HEAD `f84d2d5eb2f17d6dc415684301fb4507d3128dd6`; service root `SASE_INTRA/` beneath it | Now newer than the checkout audited by WP00. Source presence is not live deployment verification. Do not rewrite the historical audit. |
| Auth session producer | `SASE_INTRA/auth/app/redis_client.py`, `SessionManager.create_session/get_session`; `auth/app/models.py`, `UserRole` | Six required identity fields and session UUID keys confirmed. Consumer reads only exact `session:<UUID>`, never refreshes/enumerates. Current source also defines Observer/SuperObserver beyond policy v2; this service accepts policy User/SuperUser only and denies unsupported records, granting no observer privileges. |
| Auth provisioning | `SASE_INTRA/auth/SERVICE_MANAGEMENT.md`; `auth/app/service_management.py`, OWNERS/owner_request/sync_assignment | Current protocol verified: Bearer provisioning token, `service` query, first_name/last_name identity payload, one chosen role and idempotent owner PUT result. Implement owner boundary/tests; no changes to Auth owner registry. |
| Root Compose | `SASE_INTRA/docker-compose-local.yml` | Existing `sase_network`, postgres, redis, task-redis and Holon Worker confirmed. Supply a separate reviewed contribution file; do not edit/start the shared stack. |
| Routes / deployment conventions | `SASE_INTRA/openshift/routes.yaml`, `openshift/django.yaml` | Routes preserve prefixes and exclude internal worker/provisioning. Non-root, dropped capabilities, RuntimeDefault and probes observed. Supply unapplied service manifests and an integration plan. |
| Proposed working routes | Front `/computorium`; business `/computorium-api/api/v1`; minimal `/computorium-api/health`; internal `/computorium-api/internal/holon` | Centralized slug configuration; provisional and unregistered. Admin disabled; no unprefixed business endpoints. |
| Service roles | participant, educator, service_admin | Exactly one membership/effective role per principal. Course grants are separate; no central SuperUser inheritance. |
| Initial course administrator | Explicit `bootstrap_course_admin` management command, immutable central ID, existing active membership, course code, operator identity and nonblank reason | Authorized local operator action, transaction and append-only audit; never a public endpoint or automatic grant from a login/session/central role. No production grant executed here. |
| Unverified live integration | Actual portal assignment, secrets, session store, route admission and owner registration | Keep provisioning disabled by default; no production traffic, registration, database or secret access. Synthetic sessions/fake Redis stay in tests. |

Node 22.22.0 is available locally (default shell Node is older). Docker has cached PostgreSQL 17, but its socket requires sandbox escalation. Tests will use a new disposable, loopback-only PostgreSQL container with synthetic data and no existing volumes. The shared PostgreSQL or Auth Redis will not be queried. Python environment/dependencies and frontend production build are isolated under the new source root.

Implementation and measured verification results are recorded in WP01_REPORT.md after execution. Platform provisioning is source-verified and contract-tested only until actual owner registration is separately authorized and verified. This work stops after WP01.
