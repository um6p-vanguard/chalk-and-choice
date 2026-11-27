# Holon Service Integration Policy

**Version:** 2.0 · **Updated:** 23 October 2026 · **Status:** Proposed integration standard

**Scope:** All frontend, API, WebSocket, administration and asynchronous components integrated into Holon.

**Reading guide:** Sections 1–7 define the platform contract, including provisioning credentials in section 3.3. Section 8 contains authentication, routing, frontend, worker and provisioning code examples. Section 9 contains database bootstrap, Compose and ingress templates. Section 10 provides the detailed handoff checklist; section 11 links to full implementations.

## 1. Purpose and platform ownership

Holon exposes independent services through a shared public origin, currently `https://holon.ma`. An integrated service MUST use central identity, respect its registered routes, own its application data and permissions, and use the shared asynchronous execution system when it needs background work.

**MUST** indicates a requirement, **SHOULD** a recommended default, and **MAY** an optional capability. Existing exceptions require a recorded owner, reason and migration plan; legacy behavior is not a template for new services.

| Component | Responsibility |
|---|---|
| Auth (`auth/`, local `fastapi-app`) | Login, Microsoft SSO, Redis sessions, central accounts, service assignments and the React landing/user-management pages |
| Business APIs | Local profiles, service roles, resource permissions, database migrations, domain operations and task execution receipts |
| Service frontends | Namespaced user journeys, protected API calls and appropriate access/empty states |
| Holon Worker (`holon-worker/`) | Shared Celery dispatch, scheduling coordination, HTTP calls to owner APIs and email transport |
| Authentication Redis (`redis`) | Global Auth sessions and existing service caches/realtime infrastructure; isolated from task queues |
| Task Redis (`task-redis`) | Task broker, results, failure metadata and email delivery receipts; separate from authentication Redis |

The Asterion Django backend (`back/`, local `django`) is a business service. It is not a platform API gateway, shared database layer or place to implement another team's domain logic. Auth's frontend is built inside the Auth image; it does not need a separate frontend deployment.

## 2. Service identity and routing

### 2.1 Contract for new services

Every integration MUST have a registered, stable lowercase slug and explicit ownership of its frontend, API, assets, administration and optional WebSocket paths. Separate frontend and API prefixes are allowed when recorded in the route registry.

| Surface | Example for a new `room-booking` service |
|---|---|
| Frontend and frontend-owned assets | `/room-booking/*` |
| Versioned business API | `/room-booking-api/*` |
| WebSockets, if used | `/room-booking-api/ws/*` |
| Django administration | `/room-booking-api/admin/*` |
| Backend-owned static/media files | `/room-booking-api/static/*`, `/room-booking-api/media/*` |
| Documentation and public health, if exposed | `/room-booking-api/docs`, `/room-booking-api/health` |

The prefix MUST be implemented by the application, including generated links, redirects, API pagination, uploads, email links and frontend bundles. Public ingress MUST preserve the path. Specific API, admin and WebSocket routes take precedence over a broader frontend route. New services MUST NOT claim another service's paths or publish unnamespaced business endpoints.

Internal health probes MAY use an unprefixed pod-only endpoint. Worker and provisioning endpoints MUST remain on the internal network, even when their URLs include a service prefix.

### 2.2 Existing integration boundaries

These paths describe the current code; they do not certify that all corresponding production routes are deployed.

| Service | Frontend | API / administration |
|---|---|---|
| Auth | `/`, `/login`, `/forgot-password`, `/users`; assets under `/portal-assets` | `/auth/*`, including portal configuration and user/service management |
| Asterion | `/asterion/*`, including `/asterion/_next/*` and `/asterion/api/*` | `/asterion-api/api/*`, `/asterion-api/ws/*`, `/asterion-api/secure-media/*`; admin under `/asterion-api/<configured-admin-suffix>/` |
| Steps | `/steps/*` | `/steps-api/api/v1/*`; admin under `/steps-api/admin/` |
| Quiz | `/quiz/*` | Uses the Steps API backend and registered assessment endpoints |
| Astra Connect | `/astra-connect/*` | `/astra-connect-api/api/v1/*`; admin under `/astra-connect-api/admin/` |
| Support / ticketing | `/support/*` | Ticketing's current `/api/v1/*`, normally reached through the frontend's internal API connection |

Auth owns the root landing page. Asterion's frontend, assets and frontend-owned API handlers use `/asterion/*`; its Django API uses `/asterion-api/*`. Ingress forwards the full path without removing either prefix. New services MUST follow the same separation to avoid collisions.

Browser API traffic SHOULD use relative same-origin URLs. Local development uses configured service ports without requiring a local reverse proxy; reusable server-side API wrappers MUST forward only the necessary session cookie, validate browser origins for writes, and keep internal URLs out of browser bundles. Next.js base paths MUST be tested in production builds as well as development.

## 3. Identity, service access and administration

### 3.1 Central session contract

Only Auth creates, refreshes or deletes the global session. Integrated user-facing services MUST NOT introduce another password login, issue participant JWTs, or overwrite the global cookie.

| Item | Contract |
|---|---|
| Browser credential | `session_id`: opaque UUID, HttpOnly, SameSite=Lax, Path=/; Secure in production |
| Authentication store | Redis key `session:<UUID>` containing the validated central user record |
| Required record fields | `id`, `email`, `username`, `name`, `role`, `is_active` |
| Central roles | `User` and `SuperUser` only; business roles belong to each service |
| Current session lifetime | 24 hours; Auth owns its expiry and refresh rules |

Backends MUST use a shared authentication component, validate the UUID before looking it up, parse the Redis document defensively, require a positive integer central ID and valid identity fields, and deny inactive or invalid sessions. Missing, malformed, expired or revoked authentication returns JSON `401`; authentication infrastructure failure returns `503` and denies access. A valid user without service permission receives `403`.

Browser sessions MUST be accepted from the cookie only, never query parameters, request bodies, bearer headers or browser storage. Consumers MUST NOT enumerate sessions or independently refresh their TTL. Session-store connections need bounded timeouts and connection pooling. Authentication Redis MUST be distinguished from cache and task Redis; use `AUTH_REDIS_URL` or the existing documented framework-specific equivalent.

For example, a `session:<UUID>` value has this shape (illustrative identity):

```json
{
  "id": 42,
  "email": "person@example.com",
  "username": "person",
  "name": "Example Person",
  "role": "User",
  "is_active": true
}
```

The UUID is an opaque lookup key, not a JWT. This central record does not imply service membership or any local staff permission.

### 3.2 Local identity and service permissions

Auth records which services a user is assigned to. A central SuperUser may manage those assignments, selecting roles advertised by the destination service. Ordinary users see only their assigned services on the landing page. Navigation visibility is not an authorization boundary: every API MUST independently enforce active local membership, role and resource permissions.

A service MUST bind its local profile to the immutable central user ID, reconcile normalized email changes, and avoid duplicate profiles. It MUST NOT copy central passwords or grant local staff/superuser privileges from a browser-supplied role or the central role alone. Provisioning endpoints MUST use their dedicated internal service identity; worker tokens are a separate credential.

Missing service membership or a required domain profile MUST produce a useful access message. A participant with no program assignments MUST see an appropriate empty state, not a fabricated workflow or an error loop. A user may have multiple program assignments; their workflow state, reservations and results remain independently scoped.

Unauthenticated pages go to central login; protected APIs return JSON, not an HTML login redirect. Password login and Microsoft SSO currently return to the Holon landing page. Services MUST NOT promise that a `next` parameter bypasses that destination. Central logout uses `POST /auth/logout`.

### 3.3 Service provisioning and its token

Provisioning is the server-to-server contract used by Auth's superuser management page to discover a service's roles and create or link its local user accounts. Auth MUST authorize the central superuser before calling the owner API. The owner MUST perform its own database writes, validate the selected local role and identity, and preserve business records. Auth and Holon Worker MUST NOT connect directly to another service's database.

Three credentials have different purposes and MUST NOT be interchanged:

| Credential | Caller and purpose |
|---|---|
| Browser `session_id` cookie | User authentication through the global Redis session |
| `HOLON_PROVISIONING_TOKEN` | Auth calling a business API's internal role catalog and account-provisioning endpoints |
| Worker `HOLON_<OWNER>_TOKEN` / API `HOLON_WORKER_TOKEN` | Holon Worker executing registered jobs in that owner API |

The current provisioning implementation uses **one shared `HOLON_PROVISIONING_TOKEN`**, configured with the same value in Auth and every backend receiving provisioning calls. It is not a separate per-owner variable like the worker credentials. Production MUST use a generated secret supplied at deployment time. The local Compose fallback, `local-auth-provisioning-token`, is development-only and MUST NOT be deployed to production.

Auth sends `Authorization: Bearer <HOLON_PROVISIONING_TOKEN>`. Receiving endpoints MUST reject a missing or incorrect credential, use constant-time comparison, and validate the service identifier. A browser session, even a central SuperUser's session, MUST NOT authenticate this internal endpoint. The token MUST NOT enter browser bundles, `NEXT_PUBLIC_*`/`VITE_*` variables, query strings, API responses or logs. It is distinct from session-signing, database, SMTP, worker and internal identity-lookup credentials.

Auth's owner URL configuration currently defaults to:

| Auth environment variable | Internal provisioning base URL | Service identifier |
|---|---|---|
| `HOLON_ASTERION_PROVISIONING_URL` | `http://django:8000/asterion-api/internal/holon` | `asterion` |
| `HOLON_STEPS_PROVISIONING_URL` | `http://steps-api:8000/steps-api/internal/holon` | `steps` and `quiz` |
| `HOLON_ASTRA_PROVISIONING_URL` | `http://astra-back:8000/astra-connect-api/internal/holon` | `astra` |
| `HOLON_SUPPORT_PROVISIONING_URL` | `http://sase-ticketing:8000/internal/holon` | `support` |

These are backend network addresses, not portal destinations. `PORTAL_*` URLs do not configure provisioning. Steps and Quiz share a backend but advertise and enforce their respective service roles. New services MUST be registered in Auth's owner mapping and portal catalog as well as implementing the owner endpoints; an environment variable alone does not register a service.

Each owner implements the following routes beneath its configured base URL, retaining trailing slashes:

| Request | Contract |
|---|---|
| `GET /roles/?service=<service_id>` | Return `{"roles": [{"id": "...", "name": "...", "permissions": ["..."]}]}` using the service's actual roles |
| `PUT /users/<auth_id>/?service=<service_id>` | Validate the positive immutable Auth ID and JSON identity fields, local `role` and boolean `is_active`; create or link the local account idempotently |

The provisioning response confirms `user_id`, `role`, `is_active` and `created`. Passwords MUST NOT be transferred. Unknown roles are rejected before writing; identity collisions and changes prohibited by the service's local policy MUST return a conflict rather than overwrite another account. In Support, existing local roles and active status are managed in Ticketing; attempts to change them through provisioning return `409`. A central assignment does not grant Steps program enrollment, Astra cohort membership or Support category scope automatically.

Provisioning endpoints MUST stay off public ingress and accept calls only from the authorized internal network. Their configured base URLs MUST resolve directly to the owner API without login or HTTPS redirects. Internal HTTP is supported by the current trusted cluster/Compose network; public browser traffic remains HTTPS. Deployments requiring encrypted internal traffic MUST configure a directly reachable HTTPS endpoint and valid certificates. Auth currently does not follow redirects and uses bounded owner-call timeouts (four seconds for role discovery, eight for provisioning).

All participating processes MUST load the same secret before provisioning is enabled. Local Compose injects the root environment value into Auth and the receiving backends. In OpenShift, the updated Auth and Ticketing manifests reference Secret `holon-provisioning`, key `token`; other integrated backends MUST receive the same value through their own deployment configuration. Create the Secret before applying manifests that require it. Section 8.7 provides configuration and endpoint examples.

Rotation MUST be coordinated across Auth and every receiving backend, followed by process reload/recreation and role-catalog/provisioning checks. The current single-token contract has no dual-token overlap; mixed old/new deployments temporarily reject requests. Failed assignments MUST retain their status for retry after configuration is corrected; token rotation MUST NOT reset service databases or unlink users.

An unavailable role catalog MUST NOT silently fall back to guessed roles or allow assignment without owner validation. Diagnose missing configuration, token rejection (`401`/`403`), redirects, incorrect endpoints (`404`), startup/migration failures and network timeouts separately. Run service migrations before user seeding and serving requests; a missing schema column can prevent the entire API from starting, including its role catalog. Expose useful management errors and log only the service, safe failure category and status, never credentials.

### 3.4 Django admin and participant views

Django administration MUST live under the service's registered prefix. It uses Holon SSO and the service database's active staff/superuser permissions. A user without those permissions returns to the service home. Each Django backend MUST have its own admin session cookie name and admin-scoped path, plus a distinct CSRF cookie name. Its admin session MUST NOT replace `session_id` or authenticate ordinary business APIs.

Service-local impersonation MUST be explicitly authorized and auditable, bound to the initiating administrator's active Holon session, short-lived and revocable. It MUST show the selected identity and a return action, enforce the target's permissions, and leave other services' identities unchanged. Steps currently uses a single-use two-minute ticket and a revocable participant view lasting up to 30 minutes; all Steps tabs in the same browser share that view.

State-changing browser requests MUST validate CSRF and trusted origins. Production CORS, where needed, MUST use exact origins with credentials; wildcard credentialed CORS is prohibited. A shared origin means frontends share a trust boundary: namespaces prevent collisions, not cross-service scripting attacks.

### 3.5 Shared frontend theme preference

All Holon frontends (Auth, Asterion, Steps, Quiz, Astra Connect and Support) MUST read and write the same localStorage key, **`holon-theme`**, for the user's appearance preference. This is a shared preference contract; each service keeps its own color palette and component styling.

| Item | Contract |
|---|---|
| Storage | `window.localStorage`, key `holon-theme` |
| Values | `light`, `dark`, or `system` (follow the operating system) |
| First page load | Read `holon-theme` before the first paint; apply the resolved mode before rendering the visible UI |
| No saved preference | Follow `prefers-color-scheme`; do not overwrite an existing preference with a service default |
| Theme changes | Save explicit choices to `holon-theme`; update the current page immediately |
| Other open services | Listen for storage changes and apply the new mode without reloading; follow OS changes while using system mode |
| Page coverage | Include public, login/access, error and authenticated pages through the root theme provider |
| Legacy keys | Do not read or write independent service preferences such as `theme`; `holon-theme` is authoritative |

The preference MUST NOT be used for authentication, role checks or service authorization. Session credentials remain in HttpOnly cookies. If localStorage is unavailable, the page MUST still render, using system appearance; theme controls SHOULD continue to work for the current page. A service MAY mirror the resolved mode into a presentation-only cookie for server-rendered logos, but that cookie MUST NOT override `holon-theme` after the client initializes.

LocalStorage is scoped to an exact origin (scheme, hostname and port), not a URL path. All services under `https://holon.ma` therefore share this key, including services at `/asterion`, `/steps`, `/quiz`, `/astra-connect` and `/support`. Direct-port local development such as `localhost:8001` and `localhost:3002` has separate storage: each uses the same key and behavior, but values do not automatically cross ports. Different subdomains or HTTP/HTTPS origins also do not share localStorage. A local reverse proxy is not required by this convention.

Next.js services SHOULD configure `next-themes` with `storageKey="holon-theme"`, `defaultTheme="system"` and `enableSystem` in the root layout. Preserve its pre-paint bootstrap script and use `suppressHydrationWarning` on the root HTML element. Custom React/Vite providers MUST provide equivalent initialization, persistence and storage/system-change listeners. Section 8.4 includes the Next.js example. Verify direct loads with a saved opposite-to-system mode, navigation between services, cross-tab updates, no saved preference and unavailable storage.

## 4. Shared asynchronous execution

### 4.1 Required architecture

Integrated services MUST submit asynchronous work through Holon Worker. New integrations MUST NOT add a dedicated per-service Celery worker or Beat deployment to the Holon stack. They register an owner and tasks with the shared system; integrations needing a different execution model require a recorded platform exception.

The worker contains transport and dispatch code. It MUST NOT have application database URLs, database credentials, ORM models, or business-service source mounts. Domain functions run through authenticated internal HTTP endpoints in the API that owns them, using that API's own database connection.

The execution flow is:

```text
Owner transaction -> owner outbox -> task Redis -> Holon Worker
-> authenticated owner API -> owner database + execution receipt
-> worker delivers any rendered email notifications
```

The shared worker **does not load or run each service's Python task function**. At startup, `holon-worker/worker/celery_app.py` reads the explicit `TASKS` registry and registers a small Celery dispatch wrapper for each versioned task name (plus supported legacy aliases). The owner publishes that name and JSON arguments through its durable outbox. When a worker consumes the message, the wrapper sends the job ID, name, arguments and correlation ID to the configured owner's `execute/` endpoint using that owner's worker token. The owner API validates the token and task ownership, locks the job ID, then imports `TaskSpec.handler` from **its own installed service code** and calls the task's `.run()` method. The owner records the result and execution receipt in its database and returns the result to the worker. The worker can therefore dispatch a new task only after its registry and the owner API both know the same specification; adding a Python function alone does not make it discoverable.

Each owner remains responsible for validating job arguments, enforcing business rules and preserving durable state. Worker execution is a machine identity, not a logged-in user; jobs initiated by a user MUST be authorized before enqueueing, with any actor context carried explicitly and rechecked where the operation requires it.

Owner URLs and credentials are operator configuration. A message MUST NOT select a destination URL, database, SMTP account or arbitrary import path. Owner endpoints MUST accept only the matching service token and registered tasks; a browser session does not grant worker access.

### 4.2 Task contracts and onboarding

The task allowlist is `holon-worker/shared/holon_tasks/registry.py`. Every domain task MUST declare a stable, versioned name such as `holon.steps.grade_online_exam.v1`, its owning service, fixed handler, queue and execution mode. Native task names are compatibility aliases, not an alternative to registration.

To add a task, the team MUST:

1. Implement and test the domain function in the owner API and authorize its producer.
2. Register the task and any new owner, queue or email source in the shared worker and owner adapters. A new owner is not enabled merely by adding an environment variable.
3. Define JSON-compatible arguments/results, `schema_version`, stable job identity and correlation metadata. Send identifiers rather than database connections or live ORM objects.
4. Publish through a durable owner outbox after the domain transaction commits. Rollback MUST discard the message; broker failure MUST leave it available for later publication.
5. Provide owner-side receipts and idempotency/conflict checks so a repeated job ID cannot silently repeat or change an operation.
6. Deploy compatible worker and owner adapter versions together, apply owner migrations, and verify end-to-end delivery before enabling producers.

Django owners use the shared `HolonTask` / `holon-tasks[django]` adapter so existing `.delay()` and `.apply_async()` calls publish through the outbox. FastAPI owners implement equivalent durable publication and, where they register domain tasks, execution receipts in their own database. The shared email-delivery task is `holon.notifications.send_email.v1`.

Short domain operations SHOULD commit effects and the execution receipt atomically. Long operations that intentionally commit progress MUST declare non-atomic execution and a recovery procedure. Task links, callbacks and chords are not currently accepted by the Django adapter; they require an explicit versioned workflow contract rather than an implicit chain.

### 4.3 Queues and scheduling

Local Compose runs one `holon-worker` container supervising two pools and one Beat process. This consolidates execution infrastructure; it does not move database work out of the owner API.

| Queue | Pool | Current purpose |
|---|---|---|
| `notifications` | Fast | Shared email delivery and owner notification tasks |
| `asterion` | Fast | Asterion business tasks |
| `ticketing` | Fast | Ticketing notification outbox publication |
| `steps.default` | Fast | Steps workflow transitions, windows and closeouts |
| `steps.heavy` | Heavy | Imports, grading, anonymization and bulk operations |
| `scheduled` | Fast | Owner outbox flushes |

New queue registrations MUST be consumed by a defined pool in every deployment. Heavy work MUST NOT occupy all capacity used by notifications and scheduling. Current local concurrency defaults are two fast processes and one heavy process, with prefetch set to one.

Exactly one Beat scheduler MUST run per deployment/broker. Production MAY scale fast and heavy pools independently using the same worker image, with a separate singleton Beat workload. Multiple replicas MUST NOT each start the local supervisor's default Beat process.

Schedule definitions remain in the owner database and are exported through internal APIs. Persistent Beat state, one-off publication identities and owner dispatch metadata MUST survive normal restart. Current owner schedule polling is every 30 seconds; outbox publication is retried periodically by the shared scheduler.

### 4.4 Retries, failure and migration

Delivery is at least once. Transient network errors and HTTP `5xx`, `423` or `429` are retried with bounded backoff and jitter; the current worker limit is eight retries. Authentication errors, unknown tasks and job-identity conflicts MUST fail without blind repetition.

An interrupted or failed non-atomic job requires review of committed progress before explicit resume or a new job ID. Timeout does not cancel a calculation already running in an owner API. Worker time limits, Redis visibility timeout, API capacity and internal HTTP/proxy timeouts MUST be compatible with the longest supported job.

When replacing old workers, teams MUST stop or coordinate old producers/schedulers, drain or explicitly reconcile queued and active work, then enable shared producers. Messages are not automatically moved from old brokers. Database and Redis volumes MUST NOT be deleted or queues purged as an integration shortcut.

## 5. Worker configuration and email

### 5.1 Connections and credentials

The local Compose stack deliberately runs **two separate Redis instances**, `redis` and `task-redis`. They are shared platform infrastructure, not a Redis deployment for every microservice. Production MUST preserve this separation with distinct authentication and task Redis endpoints.

| Redis instance | Responsibility and local connections |
|---|---|
| `redis` | Global sessions at `redis://redis:6379/0`. Auth owns session creation, refresh and deletion; business APIs validate sessions. Existing service caches/realtime components also use this instance with service-specific keys or logical databases. For example, Steps uses database `5` for its non-auth Redis data. |
| `task-redis` | Celery broker at `redis://task-redis:6379/0` and result backend at `redis://task-redis:6379/1`, shared by producers and Holon Worker. Stores queue state, task results, failure metadata and email delivery receipts. |

The separation reduces interference from task backlogs, result growth and worker traffic, and allows independent memory limits, persistence, monitoring and recovery. Different logical database numbers on a single Redis instance do **not** provide the same resource or operational isolation. Both local instances currently enable append-only persistence and have separate data volumes.

Services MUST NOT point Celery at authentication Redis or look up browser sessions in task Redis. Cache keys and logical databases MUST be scoped so service cache operations cannot overwrite or clear Auth's `session:*` records. Cache clearing, queue recovery and deployment scripts MUST NOT use `FLUSHALL` or otherwise erase unrelated sessions, tasks or delivery receipts. Restoring one Redis instance MUST NOT implicitly replace the other's data.

The following URLs are local examples, not public browser destinations or production credentials. Authentication and task connections MUST be configured explicitly in every participating backend and the worker; a generic framework `REDIS_URL` may have a service-specific meaning.

| Setting | Local value / requirement |
|---|---|
| Authentication Redis | `redis://redis:6379/0`; backend session reads only |
| `CELERY_BROKER_URL` | `redis://task-redis:6379/0`; same value in owners and worker |
| `CELERY_RESULT_BACKEND` | `redis://task-redis:6379/1`; results, failures and email receipts |
| Worker-side `HOLON_<OWNER>_TOKEN` | Separate token per owner; match that owner's `HOLON_WORKER_TOKEN` |
| Owner-side `HOLON_WORKER_ENABLED` | `true` for shared execution |
| Worker-side `HOLON_<OWNER>_URL` | Internal async endpoint base URL, configured outside task messages |

Current owners are `STEPS`, `ASTERION`, `TICKETING` and `AUTH`. Local Compose supplies aligned broker/result URLs and shared tokens from the stack's root `.env`. Worker runtime, endpoint and email settings come from `holon-worker/.env.example`, then the optional ignored `holon-worker/.env`. The worker file's token/broker values do not override Compose's shared connection settings.

Production MUST inject actual credentials through Secrets or an approved secrets manager, use independent owner tokens, and keep internal endpoints off public ingress. Deployment MUST identify the shared worker/adapter image versions explicitly; a local Dockerfile alone is not evidence that a production image or workload has been published.

### 5.2 Email transport

Owner APIs own recipient lookup and business message content. Holon Worker owns the shared HTML layout (`holon-worker/worker/templates/email.html`), branding, service identity, footer, SMTP connections and delivery. Integrated owners MUST enqueue plain text with optional HTML content fragments, or return captured MIME notifications through the execution contract, rather than opening their own SMTP connections. They MUST NOT duplicate the Holon header/footer. The worker applies the same layout to every service and preserves plain-text alternatives, attachments and inline images. Use `class="holon-button"` on an action link to receive the shared button styling. Escape user-supplied values in HTML fragments.

| Setting | Meaning |
|---|---|
| `HOLON_EMAIL_TRANSPORT` | `console` for development; `smtp` for actual delivery |
| `HOLON_SMTP_HOST`, `HOLON_SMTP_PORT` | Shared SMTP endpoint |
| `HOLON_SMTP_USERNAME`, `HOLON_SMTP_PASSWORD` | SMTP credentials; worker-only Secrets in production |
| `HOLON_SMTP_FROM_EMAIL` | Shared sender address |
| `HOLON_SMTP_USE_TLS`, `HOLON_SMTP_USE_SSL` | STARTTLS or implicit TLS; configure for the server |
| `HOLON_<OWNER>_SMTP_*` | Optional owner-specific overrides of the shared settings |

Port 587 with STARTTLS is the template default; implicit TLS commonly uses port 465. Unused owner overrides MUST be omitted, not set to empty values that replace shared settings. Dummy template values MUST be replaced before enabling SMTP. Console mode records metadata; full message bodies and password-reset links MUST NOT be printed in production.

Email delivery uses stable message IDs and receipts, but SMTP cannot guarantee exactly-once delivery after a lost acknowledgement. The current receipt/result retention is seven days; `HOLON_EMAIL_RECEIPT_TTL` controls email receipt retention. Recovery and manual replay MUST account for expired receipts and partial delivery.

### 5.3 Runtime settings

The worker template also documents `HOLON_FAST_CONCURRENCY`, `HOLON_HEAVY_CONCURRENCY`, `HOLON_BEAT_ENABLED`, `HOLON_STATE_DIR`, `HOLON_SHUTDOWN_SECONDS`, and `HOLON_EMAIL_CONSOLE_BODY`. Scheduler state MUST be writable and persistent. Worker settings are server-only; no credentials or internal connection URLs may enter `NEXT_PUBLIC_*` variables or browser bundles.

## 6. Data, API and deployment requirements

### 6.1 Service data and APIs

Each service MUST use its own database and migrations. A shared PostgreSQL server is allowed; sharing another service's tables or using the Auth database as an application datastore is not. Database initialization MUST be an explicit, idempotent provisioning step before migrations, using credentials separate from the long-running API. Existing deployment exceptions MUST be recorded; worker integration MUST NOT silently move or erase existing data.

APIs MUST validate typed input, enforce resource permissions, paginate collections with bounded limits, and define upload/request limits. Retryable writes require idempotency or conflict protection. Public errors MUST use a safe message, stable error code and correlation ID without infrastructure details. Breaking task and API contract changes require explicit versioning and coordinated rollout.

| Status | Public API meaning |
|---|---|
| `400` | Invalid request or business operation |
| `401` | Missing, invalid, expired, revoked or inactive authentication |
| `403` | Authenticated identity lacks required service/resource permission |
| `404` | Resource absent, or deliberately concealed by the authorization policy |
| `409` | Conflicting state or reused idempotency key with different content |
| `422` | Input fails the documented schema or semantic validation |
| `429` | Rate limit exceeded; provide retry guidance where applicable |
| `503` | Required dependency temporarily unavailable; fail closed |

APIs MUST scope collection queries before pagination and filtering, so search/count endpoints cannot expose unauthorized records. Do not trust client-supplied owner IDs, roles or upload paths. Configure file-size/type limits, private object access and safe download headers. Browser applications must apply an appropriate Content Security Policy and avoid rendering untrusted HTML without sanitization. Namespace separation alone does not contain XSS on the shared public origin.

### 6.2 Local and production delivery

Every integration MUST run inside the root `docker-compose-local.yml` using the existing network and central Auth. Its contribution includes the API, optional frontend, service-owned database initialization/migrations, health checks and shared worker registration. It MUST NOT add another integrated worker, Beat instance or login service. Local ports are configuration, not substitutes for registered path prefixes.

Production workloads MUST support non-root OpenShift execution, disabled privilege escalation, dropped capabilities, resource requests/limits, probes and graceful shutdown. Images need identifiable versions and rollback targets. Readiness checks dependencies with bounded timeouts; liveness MUST NOT cause restart loops during an owner or Redis outage.

The shared worker needs task Redis, persistent scheduler state, reachable owner endpoints and its own health monitoring. Flower is optional and MUST remain restricted to operators. Redis, databases, worker execution/provisioning endpoints and SMTP credentials MUST NOT be publicly routed.

### 6.3 Portal and ingress configuration

`PORTAL_PUBLIC_URL` identifies Auth's public landing destination. `PORTAL_SERVICE_ORIGIN` is the fallback origin for all services; explicit `PORTAL_ASTERION_URL`, `PORTAL_STEPS_URL`, `PORTAL_QUIZ_URL`, `PORTAL_ASTRA_URL` and `PORTAL_SUPPORT_URL` override individual destinations. Empty individual overrides use the shared origin. `PORTAL_ASTERION_URL` is the Asterion public base; coordinators, admins, and unassigned Holon superusers still land on `/dashboard`.

Production uses HTTPS and Secure session cookies. Portal URL settings configure navigation, not ingress, application base paths or deployment existence. The checked-in production manifests must be reviewed against the actual route registry; navigation, application base paths and ingress routes MUST agree, and changing portal URLs alone does not deploy a service.

## 7. Observability and acceptance evidence

Logs and metrics MUST identify the owner, versioned task, safe job/correlation ID, outcome and timing. Monitor queue backlog, failed jobs, outbox age, worker pool health, scheduler availability, owner HTTP capacity and email failures. Never log browser cookies, session IDs, bearer tokens, passwords, complete session records or credential-bearing connection strings. Avoid logging task arguments or full email bodies by default.

Before handoff, teams MUST provide the following evidence:

- Registered frontend/API/admin/asset/WebSocket paths, role matrix, owner contacts, deployment configuration and migration/rollback notes.
- Missing, malformed, expired, revoked and inactive sessions are rejected; authentication outages fail closed; local roles cannot be escalated through user input.
- Missing service/profile/program access produces the correct message; admin SSO, unique cookies and service-local participant views preserve central identity boundaries.
- Provisioning tokens match across Auth and owner APIs, remain distinct from worker credentials, and are absent from frontend assets; live role discovery and idempotent account linking work over internal routes.
- Direct frontend loads, refreshes, generated URLs, assets and production builds retain their prefixes; unregistered routes are not accidentally exposed.
- Worker task names, owner tokens, queue consumers and broker URLs match; unknown tasks and credentials are rejected; worker images contain no application database credentials.
- Authentication and task Redis use separate instances/endpoints; cache and queue maintenance preserve global sessions and unrelated Redis data.
- Rollback publishes no task; broker outage retains the owner outbox; duplicate delivery does not repeat committed work; non-atomic failure follows the documented recovery process.
- SMTP console mode sends no network email; delivery retries and receipt handling are verified; only one scheduler runs; scheduler state and graceful shutdown survive restart.
- Local integration succeeds against fresh and existing data without clearing volumes, and production route, Secret, resource and probe configuration is reviewed.

## 8. Reference implementation examples

These examples are part of the integration policy. They restore the practical implementation guidance alongside the requirements above. `room-booking` is an illustrative new service, not an already registered worker owner. Application modules such as `room_booking.views` must be implemented by its team. Authentication examples establish identity; service membership, resource authorization and CSRF protection are additional required controls.

### 8.1 Shared configuration and route ownership

Keep frontend and backend namespaces separate and reuse them in route helpers, generated links and deployment configuration:

```dotenv
SERVICE_SLUG=room-booking
FRONTEND_BASE_PATH=/room-booking
API_PREFIX=/room-booking-api
WS_PREFIX=/room-booking-api/ws
PUBLIC_ORIGIN=https://holon.ma
AUTH_REDIS_URL=redis://redis:6379/0
DATABASE_URL=postgresql://room_booking:replace-me@postgres:5432/room_booking_db
```

These are templates, not production credentials. The service database role must exist before database initialization. Runtime secrets stay outside source control and frontend bundles. Auth's own Redis connection uses `REDIS_URL`; business services use `AUTH_REDIS_URL` or their documented equivalent. Services MUST NOT use task Redis to validate browser sessions.

### 8.2 FastAPI routes and Redis authentication

This example uses Pydantic 2, `email-validator` and `redis.asyncio`. Create one bounded Redis connection pool per application process and close it on shutdown. The dependency accepts only the central cookie and never refreshes its TTL.

```python
# room_booking/identity.py
import json
from typing import Annotated, Literal
from uuid import UUID

from fastapi import Cookie, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, EmailStr, Field, ValidationError
from redis.asyncio import Redis
from redis.exceptions import RedisError


class HolonPrincipal(BaseModel):
    model_config = ConfigDict(strict=True)

    id: int = Field(gt=0)
    email: EmailStr
    username: str = Field(min_length=1)
    name: str = Field(min_length=1)
    role: Literal["User", "SuperUser"]
    is_active: bool


def get_auth_redis(request: Request) -> Redis:
    return request.app.state.auth_redis


async def require_holon_user(
    session_id: Annotated[str | None, Cookie()] = None,
    redis: Redis = Depends(get_auth_redis),
) -> HolonPrincipal:
    if not session_id:
        raise HTTPException(401, "Authentication required")
    try:
        canonical_id = str(UUID(session_id))
    except ValueError:
        raise HTTPException(401, "Invalid session") from None

    try:
        raw = await redis.get(f"session:{canonical_id}")
    except RedisError:
        raise HTTPException(503, "Authentication unavailable") from None
    if raw is None:
        raise HTTPException(401, "Invalid or expired session")

    try:
        user = HolonPrincipal.model_validate(json.loads(raw))
    except (ValueError, ValidationError, TypeError, UnicodeDecodeError):
        raise HTTPException(401, "Invalid session") from None
    if not user.is_active:
        raise HTTPException(401, "Inactive account")
    return user
```

Mount routes in the application itself, including documentation and schema URLs. The `/me` example returns central identity only; domain endpoints must additionally resolve an active local profile and enforce local permissions.

```python
# room_booking/main.py
import os
from contextlib import asynccontextmanager

from fastapi import APIRouter, Depends, FastAPI
from redis.asyncio import Redis

from room_booking.identity import HolonPrincipal, require_holon_user

API_PREFIX = "/room-booking-api"


@asynccontextmanager
async def lifespan(app: FastAPI):
    client = Redis.from_url(
        os.environ["AUTH_REDIS_URL"],
        socket_connect_timeout=2,
        socket_timeout=2,
        max_connections=20,
    )
    app.state.auth_redis = client
    try:
        yield
    finally:
        await client.aclose()


app = FastAPI(
    lifespan=lifespan,
    docs_url=f"{API_PREFIX}/docs",
    redoc_url=None,
    openapi_url=f"{API_PREFIX}/openapi.json",
)
router = APIRouter(
    prefix=API_PREFIX,
    dependencies=[Depends(require_holon_user)],
)


@router.get("/me")
async def me(user: HolonPrincipal = Depends(require_holon_user)):
    return {"id": user.id, "email": user.email, "name": user.name}


app.include_router(router)
```

The resulting endpoint is `/room-booking-api/me`; `/me` must not be exposed. Protect or disable documentation according to the deployment's access policy. Do not add an endpoint that returns arbitrary Redis session records. A consumer Redis ACL SHOULD permit only session reads and necessary connection-health commands, with no session enumeration, mutation or administrative commands.

### 8.3 Django HTTP, admin and WebSocket namespaces

For Django, a setting alone does not prefix routes. Mount the service URL tree once in the root URL configuration; child modules contain relative resource paths.

```python
# config/settings/base.py
import os

SERVICE_SLUG = "room-booking"
API_SLUG = "room-booking-api"
SERVICE_ROOT = f"{API_SLUG}/"
STATIC_URL = f"/{API_SLUG}/static/"
MEDIA_URL = f"/{API_SLUG}/media/"

# This is the local Django admin session, not the Holon session.
SESSION_COOKIE_NAME = "room_booking_admin_session"
SESSION_COOKIE_PATH = f"/{API_SLUG}/admin/"
SESSION_COOKIE_DOMAIN = None
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_SECURE = os.environ.get("ENVIRONMENT") == "production"

CSRF_COOKIE_NAME = "room_booking_csrftoken"
CSRF_COOKIE_PATH = f"/{API_SLUG}/"
CSRF_COOKIE_DOMAIN = None
CSRF_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_SECURE = SESSION_COOKIE_SECURE
CSRF_TRUSTED_ORIGINS = ["https://holon.ma"]
```

Use explicitly configured local origins in development. Do not disable CSRF checks globally or treat every cross-port navigation as an unsafe write. Keep Django's CSRF middleware and the service's Holon admin SSO middleware. Cookie settings do not implement SSO: the middleware must validate the current central session and active local staff/superuser status on every admin request, bind the local admin session to that identity and redirect denied users to the frontend home. Business API authentication must continue to read `session_id`, not the admin cookie.

```python
# config/urls.py
from django.conf import settings
from django.contrib import admin
from django.urls import include, path

from room_booking.views import health_check

service_urlpatterns = [
    path("health/", health_check, name="health"),
    path("admin/", admin.site.urls),
    path("", include("room_booking.api_urls")),
]
urlpatterns = [path(settings.SERVICE_ROOT, include(service_urlpatterns))]
```

```python
# room_booking/api_urls.py
from django.urls import path

from room_booking import views

app_name = "room_booking"
urlpatterns = [
    path("reservations/", views.ReservationListView.as_view(),
         name="reservations"),
    path("reservations/<uuid:reservation_id>/",
         views.ReservationDetailView.as_view(), name="reservation-detail"),
]
```

These views must use the service's central-session authentication adapter and local permission classes. Use `reverse("room_booking:reservations")` for generated URLs. Static/media serving requires its own production configuration and access controls; defining `MEDIA_URL` does not authorize public file access. Do not use `FORCE_SCRIPT_NAME` with ingress that already forwards the full prefixed path.

```python
# config/routing.py — mount in the project's ASGI URLRouter.
from django.conf import settings
from django.urls import path

from room_booking.consumers import NotificationConsumer

websocket_urlpatterns = [
    path(f"{settings.API_SLUG}/ws/notifications/",
         NotificationConsumer.as_asgi(), name="notifications"),
]
```

WebSocket middleware must validate the central cookie and trusted Origin at the handshake. Consumers must authorize every subscribed resource and sensitive action, revalidate sessions during long-lived connections, close expired/revoked sessions and enforce message-size, rate and backpressure limits. Do not put session credentials in socket query strings. The backend socket namespace is `/room-booking-api/ws/*`; `/room-booking/*` remains the frontend namespace.

### 8.4 Next.js paths, browser clients and server requests

```typescript
// next.config.ts
import type { NextConfig } from "next";

const nextConfig: NextConfig = { basePath: "/room-booking" };
export default nextConfig;
```

Next.js builds this base path into the frontend. Use framework-aware navigation for application pages; central helpers must prefix native asset URLs and full browser redirects where the framework does not do so. Test images, icons, fonts, manifests, route handlers and production bundles as well as pages. Do not prepend the base path a second time to framework-generated paths.

The root layout MUST wrap every page in the shared theme provider, including public and error pages. All services use the same storage key; do not create another provider with a different key in a nested layout.

```tsx
// components/theme-provider.tsx
"use client";
import type { ReactNode } from "react";
import { ThemeProvider as NextThemesProvider } from "next-themes";

export function ThemeProvider({ children }: { children: ReactNode }) {
  return (
    <NextThemesProvider
      attribute="class"
      storageKey="holon-theme"
      defaultTheme="system"
      enableSystem
      disableTransitionOnChange
    >
      {children}
    </NextThemesProvider>
  );
}
```

Use `<html suppressHydrationWarning>` in the root layout because the bootstrap applies the saved mode before React hydrates. For switching, use `useTheme().setTheme("light")`, `setTheme("dark")` or `setTheme("system")`; the provider persists the choice under `holon-theme` and synchronizes other same-origin tabs. Keep theme-dependent labels hydration-safe by waiting for the client to mount before rendering the resolved theme.

```typescript
// Browser client: empty origin in same-origin production.
// Local direct-port example: NEXT_PUBLIC_API_ORIGIN=http://localhost:8010
const apiOrigin = (process.env.NEXT_PUBLIC_API_ORIGIN ?? "").replace(/\/$/, "");
const apiBase = `${apiOrigin}/room-booking-api`;

const response = await fetch(`${apiBase}/reservations/`, {
  credentials: "include",
  headers: { Accept: "application/json" },
});
```

The equivalent reusable Axios client is:

```typescript
import axios from "axios";

export const api = axios.create({
  baseURL: `${apiOrigin}/room-booking-api`,
  withCredentials: true,
});
```

The browser origin is public configuration; it must never contain pod DNS names or credentials. A separately running local frontend needs exact credentialed CORS approval on its API. Production defaults to relative URLs. No new local reverse proxy is required.

Server Components, route handlers and Server Actions do not automatically forward the browser's cookie. Use a server-only API origin and forward only the required central cookie:

```typescript
import "server-only";
import { cookies } from "next/headers";

export async function getIdentity() {
  const origin = process.env.ROOM_BOOKING_API_ORIGIN;
  if (!origin) throw new Error("API origin is not configured");
  const session = (await cookies()).get("session_id")?.value;
  return fetch(`${origin.replace(/\/$/, "")}/room-booking-api/me`, {
    headers: session ? { Cookie: `session_id=${session}` } : {},
    cache: "no-store",
    redirect: "error",
  });
}
```

For example, `ROOM_BOOKING_API_ORIGIN=http://room-booking-api:8000` belongs only in the frontend server environment. Never forward a cookie to a user-supplied URL. Service-local participant views may require an additional explicitly allowlisted cookie; do not blindly forward the full Cookie header.

These are read examples. For writes, the browser/backend-for-frontend boundary MUST check the exact trusted Origin and the framework's CSRF protection. A Django request additionally needs its matching service CSRF cookie/header pair where required. Synthesizing that pair in a server wrapper does not replace validation of the original browser request. Do not accept `Origin: null` or wildcard origins as a workaround for local development.

Render meaningful states: `401` leads to central login for pages, `403` shows service-access guidance, and `503` shows a temporary-unavailability message. Preserve JSON status responses for API clients. An authenticated user without a local profile or program must never receive a blank page or be repeatedly redirected to login.

### 8.5 Registering and submitting shared-worker jobs

Install the shared package in the owner and worker images from the same reviewed revision. Django owners use `holon-tasks[django]`. The following **new-owner template** requires adding `room_booking` to worker dispatch, scheduler/outbox integration and queue consumers before it can run; the current system does not discover a new owner from environment variables alone.

To create a Celery task for an integrated service:

1. Put the business function in the **owner backend**, for example `room_booking/tasks.py`. Register it as a Celery task with `base=HolonTask` (or configure `HolonTask` as that Django app's default task class). Keep ORM imports, domain rules and database credentials in the owner image; the worker image needs none of them.
2. Add a `TaskSpec` to the shared registry with a stable `holon.<service>.<operation>.v1` name. Set `handler` to the importable owner-side task object, `service` to the configured owner name, `queue` to a consumed queue, and `atomic` to match the task's transaction behavior. Install compatible registry revisions in **both** the owner and worker images. This handler string is an allowlisted contract, not a module that the worker imports.
3. Configure the owner's internal async URLs, adapter migrations, worker token and task Redis connection. Configure the worker's internal owner URL and matching token, and assign any new queue to a running pool. Register schedules/outbox flushing where needed. Keep these endpoints off public ingress.
4. After authorizing the initiating action, call the task's `.delay()` or `.apply_async()` from the owner. With shared execution enabled, `HolonTask` writes an owner-database outbox row in the same transaction; publication happens on commit and is retried by outbox flushing. Pass JSON-compatible IDs instead of ORM instances. A direct `send_task()` bypasses this durability contract.
5. Verify a committed request produces one outbox row, broker message, authenticated owner execution, receipt and result. Also check rollback, duplicate job IDs, owner unavailability and the configured queue before enabling production producers.

Add a specification to the existing `TASKS` tuple in `holon_tasks/registry.py`:

```python
TaskSpec(
    name="holon.room_booking.confirm_reservation.v1",
    service="room_booking",
    handler="room_booking.tasks.confirm_reservation",
    queue="room_booking",
    atomic=True,
),
```

Add the queue to `QUEUES` and the intended fast/heavy pool. Register owner HTTP defaults and credentials, periodic outbox flushing and any required schedules. Both the worker and the owner must resolve the same task specification. Handler import paths are allowlisted in code, never supplied by a caller.

```python
# Owner Django settings, after the ordinary application settings.
from holon_tasks.django_app.settings import configure

configure(globals(), "room_booking")
```

```python
# Additional owner URL; internal network only, never public ingress.
path(
    "room-booking-api/internal/async/",
    include("holon_tasks.django_app.urls"),
),
```

The adapter provides `execute/`, `outbox/publish/`, `schedules/` and schedule-dispatch acknowledgement endpoints. Apply the adapter migrations in this owner's database. Restrict access by network policy and the owner's worker token; a browser session grants no access to them.

```python
# room_booking/tasks.py — domain logic runs in the owner API.
from celery import shared_task
from holon_tasks.django_app.producer import HolonTask

from room_booking.models import Reservation


@shared_task(base=HolonTask, name="room_booking.tasks.confirm_reservation")
def confirm_reservation(reservation_id):
    reservation = Reservation.objects.select_for_update().get(
        pk=reservation_id
    )
    if reservation.status != "confirmed":
        reservation.status = "confirmed"
        reservation.save(update_fields=["status"])
    return {"reservation_id": str(reservation.pk), "status": "confirmed"}
```

The model and status transition above are illustrative. In production, validate domain invariants and authorize the initiating user before creating the operation. The atomic owner adapter supplies the transaction for this handler. Any eager/unit-test invocation must also provide a transaction when using row locks.

```python
from django.db import transaction

from room_booking.models import Reservation
from room_booking.tasks import confirm_reservation


def create_authorized_reservation(validated_fields):
    # Called after membership/resource authorization and input validation.
    with transaction.atomic():
        reservation = Reservation.objects.create(**validated_fields)
        job = confirm_reservation.apply_async(
            args=[str(reservation.pk)],
            task_id=f"reservation-confirm:{reservation.pk}:v1",
        )
    return reservation, job.id
```

With shared execution enabled, `.apply_async()` records the outbox row inside this transaction and publishes after commit. Do not move the call into `transaction.on_commit()`: that would separate durable intent from the domain transaction. Do not replace it with a direct broker publication. Reusing the same job ID for different arguments must fail; API retries also need request-level idempotency so they cannot create a second reservation. Non-atomic jobs need explicit checkpoints and a recovery procedure instead of relying on automatic replay.

For an existing Steps task, the current owner-side interface remains:

```python
from steps_project.steps.tasks import grade_online_exam_results_task

job = grade_online_exam_results_task.delay(run_id)
# Registered as holon.steps.grade_online_exam.v1 on steps.heavy.
# Domain execution and progress remain in the Steps API/database.
```

FastAPI owners must implement equivalent durable outbox and execution-receipt behavior in their own database; use the Auth and ticketing adapters as references. Calling `send_task()` alone does not satisfy that contract. The worker image must not import the example Reservation model or receive its database credentials.

### 8.6 Worker and SMTP environment examples

For an existing Steps integration, set these **owner API** variables:

```dotenv
HOLON_WORKER_ENABLED=true
HOLON_WORKER_TOKEN=replace-with-steps-worker-secret
CELERY_BROKER_URL=redis://task-redis:6379/0
CELERY_RESULT_BACKEND=redis://task-redis:6379/1
```

Matching **worker** variables are:

```dotenv
CELERY_BROKER_URL=redis://task-redis:6379/0
CELERY_RESULT_BACKEND=redis://task-redis:6379/1
HOLON_STEPS_URL=http://steps-api:8000/steps-api/internal/async/
HOLON_STEPS_TOKEN=replace-with-steps-worker-secret
HOLON_FAST_CONCURRENCY=2
HOLON_HEAVY_CONCURRENCY=1
HOLON_BEAT_ENABLED=true
HOLON_STATE_DIR=/var/lib/holon-worker
HOLON_EMAIL_TRANSPORT=console
HOLON_EMAIL_CONSOLE_BODY=false
```

This is a subset for one owner; use `holon-worker/.env.example` for all enabled owners and current defaults. In local Compose, shared tokens come from the stack's root `.env` and override worker-file token values. Use a different secret for every owner and a separate provisioning secret. Persist scheduler state at the configured state directory and run only one Beat. No `DATABASE_URL` belongs in the worker environment.

For actual email delivery, configure **only the worker** with real values replacing these placeholders:

```dotenv
HOLON_EMAIL_TRANSPORT=smtp
HOLON_SMTP_HOST=smtp.example.com
HOLON_SMTP_PORT=587
HOLON_SMTP_USERNAME=mailer
HOLON_SMTP_PASSWORD=replace-with-smtp-secret
HOLON_SMTP_FROM_EMAIL=no-reply@example.com
HOLON_SMTP_USE_TLS=true
HOLON_SMTP_USE_SSL=false
```

The Django settings adapter installs the shared email backend, so owner code can render messages normally:

```python
from django.core.mail import send_mail

send_mail(
    subject="Reservation confirmed",
    message=rendered_text,
    from_email="no-reply@example.com",
    recipient_list=[authorized_recipient_email],
    html_message=rendered_html,
)
```

The owner resolves recipients and renders business content. Within a worker-executed handler, notifications are captured in the owner receipt; outside it, the adapter enqueues through the owner outbox. The shared HTML layout is applied in Holon Worker before SMTP delivery. Keep related domain writes and notification intent in the same transaction. Email receipt expiry and SMTP acknowledgement loss still require the recovery rules in section 5. Astra Connect uses its own durable email outbox and authenticated `/astra-connect-api/internal/async/outbox/publish/` endpoint; its `HOLON_WORKER_TOKEN` must match the worker's `HOLON_ASTRA_TOKEN`.

### 8.7 Provisioning configuration and endpoint protection

For local Compose, set `HOLON_PROVISIONING_TOKEN` in the stack's root environment. The same server-only variable must reach Auth and every owner API. Do not place it in a frontend environment file or substitute a worker token.

```dotenv
# Root stack .env; replace with a generated secret outside local development.
HOLON_PROVISIONING_TOKEN=local-auth-provisioning-token

# Auth-only optional URL overrides; these defaults already match Compose.
HOLON_ASTERION_PROVISIONING_URL=http://django:8000/asterion-api/internal/holon
HOLON_STEPS_PROVISIONING_URL=http://steps-api:8000/steps-api/internal/holon
HOLON_ASTRA_PROVISIONING_URL=http://astra-back:8000/astra-connect-api/internal/holon
HOLON_SUPPORT_PROVISIONING_URL=http://sase-ticketing:8000/internal/holon
```

Auth reads URL overrides from its own process environment; a root `.env` value is not automatically forwarded into a container. Add overrides to the Auth service's `environment`/`env_file` or production deployment when needed. The existing local Compose file explicitly forwards the shared token to Auth and the receiving backends.

In OpenShift, create the shared Secret once if it does not already exist. If an approved provisioning token is already in use, populate this Secret with that existing value instead of generating a different token for only some backends. Run this from an operator terminal; do not enable command tracing or commit the generated value.

```sh
oc create secret generic holon-provisioning -n sase-holon-ns1 \
  --from-literal=token="$(openssl rand -hex 32)"
```

Add the following environment entry to **Auth and each receiving business API**. This reference is already used by the updated Auth and Ticketing manifests; it does not automatically configure other deployments.

```yaml
env:
  - name: HOLON_PROVISIONING_TOKEN
    valueFrom:
      secretKeyRef:
        name: holon-provisioning
        key: token
```

Restrict Secret access and network connectivity to the participating workloads. Updating a Secret used as an environment variable does not update already running processes; recreate/roll the affected deployments together. Never expose internal provisioning paths through an OpenShift Route.

The following FastAPI example protects an illustrative `room-booking` role catalog. The API prefix is implemented in the application. Its team must separately implement the transactional user endpoint from section 3.3 and register `room-booking` in Auth before using the portal.

```python
import os
from secrets import compare_digest

from fastapi import APIRouter, Depends, HTTPException, Request

provisioning = APIRouter(
    prefix="/room-booking-api/internal/holon",
    include_in_schema=False,
)


def require_provisioning(request: Request) -> None:
    token = os.environ.get("HOLON_PROVISIONING_TOKEN", "")
    supplied = request.headers.get("Authorization", "")
    if not token or not compare_digest(supplied, f"Bearer {token}"):
        raise HTTPException(403, "Service authentication required.")


@provisioning.get("/roles/", dependencies=[Depends(require_provisioning)])
def provisioning_roles(service: str):
    if service != "room-booking":
        raise HTTPException(404, "Service not found.")
    return {
        "roles": [
            {
                "id": "MEMBER",
                "name": "Member",
                "permissions": ["Create and manage own room reservations"],
            }
        ]
    }


# In the API application: app.include_router(provisioning)
```

The service's business routes still use the Holon cookie and local authorization; they MUST NOT accept this provisioning bearer token as a user session. Conversely, the internal provisioning route MUST reject browser cookies without the correct machine credential. Test both boundaries, repeated account provisioning, invalid roles, identity conflicts, and rotation before handoff.

## 9. Database bootstrap and deployment examples

### 9.1 Idempotent database initialization

Supply an executable `scripts/ensure-database.sh`. This PostgreSQL template assumes the least-privileged service role has already been provisioned. Run one initializer at a time per database, before migrations, with administration credentials available only to that initializer.

```sh
#!/usr/bin/env sh
set -eu

: "${PGHOST:?PGHOST is required}"
: "${PGPORT:=5432}"
: "${POSTGRES_USER:?POSTGRES_USER is required}"
: "${POSTGRES_PASSWORD:?POSTGRES_PASSWORD is required}"
: "${SERVICE_DB_NAME:?SERVICE_DB_NAME is required}"
: "${SERVICE_DB_OWNER:?SERVICE_DB_OWNER is required}"

case "$SERVICE_DB_NAME" in
  *[!a-z0-9_]*) echo "Invalid SERVICE_DB_NAME" >&2; exit 2 ;;
esac
export PGPASSWORD="$POSTGRES_PASSWORD"
export PGCONNECT_TIMEOUT=3
export PGOPTIONS='-c statement_timeout=30000'

attempt=0
until pg_isready -h "$PGHOST" -p "$PGPORT" \
  -U "$POSTGRES_USER" -d postgres -t 2; do
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 30 ]; then
    echo "PostgreSQL did not become ready" >&2
    exit 1
  fi
  sleep 2
done

exists=$(psql -X -v ON_ERROR_STOP=1 \
  -h "$PGHOST" -p "$PGPORT" -U "$POSTGRES_USER" -d postgres \
  -tAc "SELECT 1 FROM pg_database WHERE datname = '$SERVICE_DB_NAME'")
if [ "$exists" != "1" ]; then
  createdb -h "$PGHOST" -p "$PGPORT" -U "$POSTGRES_USER" \
    --owner "$SERVICE_DB_OWNER" -- "$SERVICE_DB_NAME"
fi
```

The name is validated before SQL interpolation. Errors must fail the initializer; an existing database is preserved. Never print credentials, enable shell tracing with secrets, drop an existing database or run bootstrap from an HTTP request. Rehearse fresh-volume and existing-volume runs, including a second no-op initialization. Apply owner migrations only after initialization succeeds. PostgreSQL role grants and cross-database connection restrictions must enforce ownership; naming a database alone does not isolate it.

### 9.2 Contribution to the root local Compose stack

This fragment illustrates a new Django owner; image names, entrypoint, ports and secret sources must be adapted to its repository. The API image must contain the application and the shared adapter. The database owner role is provisioned separately. The existing stack supplies `postgres`, `redis`, `task-redis`, central Auth and Holon Worker.

```yaml
services:
  room-booking-db-init:
    image: postgres:17-alpine
    restart: "no"
    entrypoint: ["/bin/sh", "/bootstrap/ensure-database.sh"]
    environment:
      PGHOST: postgres
      PGPORT: "5432"
      POSTGRES_USER: ${DB_ADMIN_USER:?required}
      POSTGRES_PASSWORD: ${DB_ADMIN_PASSWORD:?required}
      SERVICE_DB_NAME: room_booking_db
      SERVICE_DB_OWNER: room_booking
    volumes:
      - ./room-booking/scripts/ensure-database.sh:/bootstrap/ensure-database.sh:ro
    networks: [sase_network]

  room-booking-api:
    image: ${ROOM_BOOKING_API_IMAGE:?required}
    entrypoint: ["/bin/sh", "-ec"]
    command:
      - python manage.py migrate && exec python manage.py runserver 0.0.0.0:8000
    environment:
      DATABASE_URL: ${ROOM_BOOKING_DATABASE_URL:?required}
      AUTH_REDIS_URL: redis://redis:6379/0
      HOLON_WORKER_ENABLED: "true"
      HOLON_WORKER_TOKEN: ${HOLON_ROOM_BOOKING_TOKEN:?required}
      CELERY_BROKER_URL: redis://task-redis:6379/0
      CELERY_RESULT_BACKEND: redis://task-redis:6379/1
    depends_on:
      room-booking-db-init:
        condition: service_completed_successfully
    ports: ["127.0.0.1:8010:8000"]
    networks: [sase_network]
```

Port 8010 is illustrative and must be checked for conflicts. `runserver` is local-only; production uses the service's reviewed ASGI/WSGI entrypoint and controlled migrations. Add the optional frontend with its configured `/room-booking` base path and public local API origin. Configure exact local allowed hosts, origins and CSRF settings in the owner. Add dependency health checks and bounded retry behavior appropriate to the service.

Extend the **existing** Holon Worker configuration with this owner URL/token and the registration described in section 8.5. Do not add a `room-booking-worker` or `room-booking-beat` service, and do not mount application source or database credentials into Holon Worker. The owner must not depend on worker startup: it can retain jobs in its outbox while the worker is unavailable.

Run from the directory containing the root Compose file:

```sh
docker compose -f docker-compose-local.yml config --quiet
docker compose -f docker-compose-local.yml up -d --build
docker compose -f docker-compose-local.yml logs -f holon-worker
```

For an existing deployment, first follow the drain/reconciliation process in section 4.4. Never use volume deletion or queue purges to make integration tests pass.

### 9.3 Production ingress without path rewriting

This OpenShift fragment routes one public resource and the frontend. Register additional approved API resources, admin, assets and sockets explicitly. Do not publish the whole backend prefix if it would also expose internal worker/provisioning paths.

```yaml
apiVersion: route.openshift.io/v1
kind: Route
metadata:
  name: holon-room-booking-reservations
spec:
  host: holon.ma
  path: /room-booking-api/reservations
  to:
    kind: Service
    name: room-booking-api
  port:
    targetPort: http
  tls:
    termination: edge
    insecureEdgeTerminationPolicy: Redirect
---
apiVersion: route.openshift.io/v1
kind: Route
metadata:
  name: holon-room-booking-web
spec:
  host: holon.ma
  path: /room-booking
  to:
    kind: Service
    name: room-booking-web
  port:
    targetPort: http
  tls:
    termination: edge
    insecureEdgeTerminationPolicy: Redirect
```

Ingress must preserve the full path and support WebSocket upgrades on `/room-booking-api/ws/*` when used. Verify path matching against the deployed ingress controller: the frontend route must not serve backend or internal URLs accidentally. Internal routes must be inaccessible from the public origin even when their tokens are omitted or invalid.

Production manifests must specify non-root execution compatible with OpenShift's assigned UID, `allowPrivilegeEscalation: false`, dropped capabilities, resource requests/limits, readiness/liveness probes, graceful termination and persistent writable paths where needed. Keep secrets in approved Secret resources and pin identifiable image versions. Application pods use their service database account; only bootstrap/migration jobs receive any additional privileges they actually require.

## 10. Detailed handoff checklist

The concise gates in section 7 are mandatory. The following details make the required evidence reproducible for a new service.

### 10.1 Ownership and contracts

- Record business and technical owners, on-call contacts, repositories and image locations.
- Register frontend, API, admin, assets, WebSocket, docs and health routes; list internal routes separately.
- Provide a role/permission matrix distinguishing central User/SuperUser from local business and staff/superuser roles.
- Document data classification, retention, database ownership, dependency failures and migration/rollback procedures.
- Supply API schemas and versioned task names, payload schemas, queues, retry limits and recovery ownership.

### 10.2 Authentication and authorization evidence

- Missing, malformed, unknown, expired, deleted and inactive sessions return JSON `401`; invalid Redis JSON is handled safely.
- Redis outages return `503` without granting access; no authentication check extends session TTL outside Auth.
- Body/query/header identities and central roles cannot impersonate a user or grant local privileges.
- Valid authentication without membership/resource permission returns `403`; frontend access and empty states remain useful.
- Central logout prevents subsequent business and admin access, including when a local admin cookie remains.
- Admin SSO uses fresh central identity, active local permissions and unique cookies; the admin cookie alone cannot authenticate business APIs.
- Browser writes reject untrusted origins and missing/invalid CSRF protection; permitted local cross-port navigation still works.
- Session IDs, tokens, passwords, complete Redis records and sensitive email contents do not appear in test output or logs.
- Auth can fetch the live role catalog and create/link an account using the shared provisioning token; a browser cookie or worker token alone is rejected.
- Missing/mismatched provisioning credentials, owner redirects, unreachable APIs and migration failures produce actionable errors without guessed roles or duplicate accounts.
- Production Secret references, all receiving deployments and the coordinated token-rotation/retry procedure are documented and tested.

### 10.3 Routing and operational evidence

- Direct loads and refreshes of nested pages work; JS, CSS, images, icons, fonts and manifests retain the frontend namespace.
- Backend business, admin and WebSocket URLs retain the API namespace; equivalent unprefixed routes are not exposed.
- Production browser requests use the registered public paths; internal origins and secrets are absent from built frontend assets.
- API errors remain JSON; frontend `401`, `403`, no-profile/no-program and temporary dependency failures have distinct behavior.
- Two services can run together without cookie, route or asset collisions; socket expiry and permission changes are enforced.
- Every frontend uses `holon-theme`, applies a saved mode on the first paint (including public/error pages), persists explicit changes and updates other same-origin tabs. Test system fallback, storage unavailability and conflicting legacy keys; document separate localhost-port storage.
- Fresh and existing database bootstrap/migration runs succeed without destroying data; the second bootstrap is a no-op.
- Container probes and shutdown behavior are demonstrated; database/Redis failure does not create unbounded retries or restart storms.
- Auth session validation uses authentication Redis, while Celery producers and Holon Worker use task Redis; persistence, memory limits and recovery procedures are defined separately.

### 10.4 Worker and delivery evidence

- Owner and worker registry versions agree; every queue has a consumer and every owner has a separate credential.
- Internal endpoints reject invalid credentials, unknown tasks and altered job identities; they are not publicly routed.
- Domain rollback leaves no published job; a broker outage retains durable intent; recovery publishes pending outbox rows.
- Duplicate execution returns the recorded result without repeating committed side effects; changed payloads with the same ID fail.
- Non-atomic failures, long-running HTTP timeouts, interrupted execution and expired receipts have documented recovery tests.
- Scheduling survives restart with one Beat; owner schedule changes and disabled entries are reflected correctly.
- Business email content remains with the owner; the shared HTML layout and SMTP remain with the worker. Console transport makes no SMTP connection.
- Tests cover SMTP retries/partial delivery and task failures; metrics identify owner, job, outcome and latency without secret payloads.
- Unit, integration, permission and contract tests pass; dependency/container and secret scans meet platform requirements.
- Production-like migration rehearsal, image rollback targets, route/Secret review and security review are recorded before handoff.

Exceptions require a documented scope, owner, reason, compensating controls and migration/review date approved by the platform owner. An existing exception is not permission to introduce the same behavior in a new service.

## 11. Implementation references

The examples above are maintained with this policy. These repository sources provide the full implementations and service-specific operational details:

- **Shared worker contract and operations:** `holon-worker/README.md`.
- **Task allowlist and queue ownership:** `holon-worker/shared/holon_tasks/registry.py`.
- **Django producer, receipts, schedules and email adapter:** `holon-worker/shared/holon_tasks/django_app/`.
- **Worker dispatch, SMTP and scheduler:** `holon-worker/worker/`.
- **Complete worker environment template:** `holon-worker/.env.example`.
- **Auth service assignments and provisioning:** `auth/SERVICE_MANAGEMENT.md`.
- **Portal URL configuration:** `auth/frontend/README.md`.
- **Steps participant-view contract:** `Steps/HOLON_IMPERSONATION.md`.
- **Local and production configuration:** `docker-compose-local.yml` and `openshift/`.

This revision retains practical framework, authentication, bootstrap and deployment examples while replacing per-service workers with the shared execution contract. It also updates central roles, admin SSO, portal ownership, frontend/API namespaces and the shared provisioning-token contract, with local and OpenShift setup examples. Historical repository findings are omitted where they no longer describe the current integration; they must not override the current contracts or the implementation evidence above.
