# WP05 preflight

27 November 2026. Workspace HEAD `1c0225f1eb5232d7e325cbdf610bfc0d8b17a6e2`. Tracked legacy source is clean. Root architecture and policy, Computorium and work-package documents are already untracked. Captured a SHA-256 inventory of 192 files before edits. No applicable AGENTS.md was found.

Reviewed the root Holon policy v2.0, amended WP00 domain, ERD, permissions and sequencing, WP01–WP04 reports and preflights, and the Computorium API, authoring and integration contracts. The source has 30 domain models and nine foundation migrations. Existing academic commands serialize offering updates, and composition authoring has separate grants and immutable v1/v2 manifests. The release design uses the existing offering lock, explicit instructor and administration grants, immutable source IDs, scoped unions and live enrollment eligibility.

Read the mounted Holon owner contract in Auth's `app/service_management.py` and central session entry points. Root HEAD is `f84d2d5eb2f17d6dc415684301fb4507d3128dd6`, Auth HEAD is `405b2485ab2b532d43c1b8e6ddc2b2bd514c77df`. The mounted stack already has local submodule differences. Provisioning and browser sessions remain separate identities. The new routes use the existing browser namespace.

Baseline ran on a new PostgreSQL 17 tmpfs container on loopback port 55439 with separate migration and runtime roles. A populated WP04 database was migrated through 0009 and seeded with `seed_demo --outcomes`. The complete unchanged backend suite passed 168 tests in 22.83 seconds and the unchanged Next production build passed. The unchanged Chrome suite passed all 27 tests in 35.4 seconds before source changes. The browser harness substitutes synthetic session lookup and sends application requests to real Django and PostgreSQL.
