# WP07 private artifact contract

Artifact bytes belong to the service. Delivery records are owned by a specific attempt, task part, offering, enrollment and central-ID-bound uploader. PostgreSQL owns metadata and references. The object backend owns bytes. Objects never enter the public asset tree.

| Root and purpose | Accepted initial profile |
| --- | --- |
| Delivery source for manual script, function or class | UTF-8 source up to 128 KiB. Use the suffix implied by the published language (Python, C, C++, Java, JavaScript, Julia or R). Code is inert text. Automatic publication remains blocked. |
| Delivery source for a PNG plot question | UTF-8 `.txt` source up to 128 KiB. Every WP07 plot question binds an exact staged source. |
| Delivery file response | Published allowlist intersection with `text/plain` (`.txt`), `text/csv` (`.csv`) and `image/png` (`.png`). Raw and stored bytes fit the published cap and the 10 MiB service cap. Text safely decodes as UTF-8 and excludes binary controls and markup. CSV parses as bounded literal cells. PDFs, JPEGs, archives and other scanner-dependent types stay unavailable. |
| Delivery plot | Published PNG permission and cap, private source reference for this exact part. A static image of at most 2048 × 2048 and 4,194,304 pixels is decoded and sanitized into a PNG. Validation rejects malformed envelopes, animation, trailing data and unsafe chunks. |
| Curriculum resource or private test | Reserved private ownership and purpose. No WP07 curriculum upload/read endpoint or publication attachment. |

A code response uses `{"source_artifact_id":"uuid"}`. A file response uses `{"artifact_id":"uuid"}`. A plot response uses both slots with the same exact source UUID and SHA-256 as the uploaded PNG's server-derived association. These are the only keys. All saved slots must be ready and coherent. Clear is the existing WP06 draft operation. The server provides no execution or test result.

## Lifecycle and limits

The binary upload endpoint accepts bytes with an exact advertised Content-Length. It authenticates and checks release, recipient, attempt, part and current writability before reading the stream. Input is bounded and staged in a private temporary stream. Persistent metadata is reserved under the existing owner and attempt locks after validation. Per learner and offering the service caps storage at 128 MiB and 256 objects, with up to 20 objects per task part and attempt. Failed reservations and superseded data count. Excess quota is 429 and excess bytes are 413.

The upload UUID is unique per attempt. Raw content hash and canonical part/purpose/name/source metadata identify exact retry semantics. A changed identity conflicts. An upload failure leaves a pending reservation for an identical, currently authorized retry. Object keys are randomly generated independently of public artifact IDs. The backend creates keys conditionally and never replaces them. After an integrity check and fresh authorization, the row transitions from pending to ready. Integrity conflicts yield quarantine. The schema admits a reviewed quarantine-to-ready transition only with an explicit audit. Completed artifact identities are immutable. An academic submission retains the exact referenced objects. No purge or automatic disposal is defined.

Upload does not change the attempt revision. Binding changes the draft through the regular save service. Submission verifies each exact referenced object's size and digest before acquiring final locks, then rechecks the revision and immutable metadata under lock. PostgreSQL commits the submission and retention transitions together. Object operations and PostgreSQL have separate failure boundaries. No network storage work holds the attempt lock.

## Submission schema

Schema 1 is byte-compatible with WP06 for typed-only submissions and previously submitted rows. When the attempt includes an artifact response, schema 2 keeps the existing sorted answer ordering and typed values. Artifact slot values become immutable descriptors with artifact UUID, exact stored SHA-256, byte length, media type and purpose. A plot also records its source UUID and SHA-256. The frozen attempt stores the selected digest version. Encoding remains compact UTF-8 JSON, sorted keys, SHA-256. Historical rows are never rehashed.

## Private serving and production gate

The prototype has an isolated private filesystem backend and an S3-compatible adapter. Both conditionally create and read exact bytes. Filesystem storage is an explicit local opt-in outside application paths with private mode and no symlinks. Production artifacts need a separately provisioned private S3 bucket/prefix, TLS, owner credentials distinct from Auth and Worker, conditional-create enforcement and no deletion from the runtime identity. Source review identified Holon MinIO configuration. Actual endpoint, durable volume, backup/restore and scanner qualification remain separate gates. Default configuration disables artifact starts and uploads.

All downloads go through Django with fresh ownership and current membership/enrollment/assignment checks. Only a validated PNG can be served inline by explicit request. Other responses are attachment-only with safe filenames, nosniff and no-store. Metadata never exposes object keys or approval-sensitive details.

The operator report is manual and read-only by default. It identifies pending, quarantined, missing/corrupt, superseded, submitted and unregistered objects without exposing bytes or original labels. Identical authorized uploads can complete an interrupted reservation. Actual disposal requires a separate approved retention policy.

## HTTP

Let `A = /computorium-api/api/v1/assigned-releases/{release}/attempts/{attempt}/artifacts/`. Send the existing Holon cookie and the same CSRF and trusted Origin headers used for draft saves. Every endpoint resolves the release and attempt before the child.

| Method | Input and result |
| --- | --- |
| POST `A` | Exact `application/octet-stream` bytes. Set browser-generated Content-Length, percent-encoded `X-Artifact-Name` and optional `X-Artifact-Media-Type`. Query requires `task_part_id`, UUID `request_id` and `purpose`. Include `source_artifact_id` for a plot only. |
| GET `A/{artifact}/` | Opaque metadata for the current owner. Pending and quarantined return ID, purpose and state only. Ready or retained include sanitized label, size, media type, stored SHA-256 and plot source association if present. |
| GET `A/{artifact}/download/` | Verified private attachment. `?preview=1` serves a validated PNG inline. The server rechecks current entitlement after copying verified bytes to the response spool. |
| PATCH attempt `responses/` | Existing envelope and expected revision. The `value` has the slot shape from this contract. Successful binding updates the attempt revision. |
| POST attempt `submit/` | Existing envelope. A mixed attempt returns schema-2 `digest_version` and the normal immutable submission receipt. |

Use raw bytes to let WSGI scope the request before reading the upload stream. Files have one body per request. There is no multipart, presigned URL, arbitrary owner/metadata override or unauthenticated media route. An exact retry compares part, purpose, sanitized filename, derived media type, raw byte digest and source identity. The pending reservation can only complete with the same validated stored bytes. PNG saves store sanitized RGBA PNG bytes. Source and literal file saves preserve validated bytes exactly.

Use 401 for missing sessions, 403 for membership or CSRF denial, and 404 for foreign IDs and undownloadable objects. Stale revisions, changed valid retries, non-ready bindings, stale plot pairing and integrity mismatches produce 409. Invalid formats produce 422, oversize 413, quota 429 and storage outages 503. No error echoes paths or file contents. Disconnected storage never authorizes evaluation or publication.

## Operational runbook

- Start local storage with `mkdir -m 700` for a fresh absolute directory outside the repository. Set `COMPUTORIUM_ARTIFACT_BACKEND=filesystem` and `COMPUTORIUM_ARTIFACT_FS_ROOT`. The runtime OS account must own the directory. Existing entries, symlink ancestors and group/other access are treated as deployment concerns. Object reads reject symlinks. Store PostgreSQL and the local test directory independently of the frontend.
- A production S3 candidate uses `COMPUTORIUM_ARTIFACT_BACKEND=s3`, `COMPUTORIUM_ARTIFACT_S3_ENDPOINT` (HTTPS), `COMPUTORIUM_ARTIFACT_S3_BUCKET`, `COMPUTORIUM_ARTIFACT_S3_REGION`, `COMPUTORIUM_ARTIFACT_S3_ACCESS_KEY` and `COMPUTORIUM_ARTIFACT_S3_SECRET_KEY`. Use a service-owned prefix, bounded connection timeouts, read, conditionally create and prefix-scoped list permissions. Deny public access and runtime deletion. Validate non-overwrite support and TLS with the actual MinIO release and bucket policy before activation. The client uses conditional create as described in the [S3 PutObject contract](https://docs.aws.amazon.com/boto3/latest/reference/services/s3/client/put_object.html).
- Keep credentials in the deployment secret store. Never include them in Next public variables, database rows, upload logs or support exports. Use request correlation IDs and aggregate state/byte counts to track outages, pending reservations and capacity.
- Back up object bytes and database metadata as a consistent recovery set. When writes are paused, record the PostgreSQL recovery point and verify every retained object against the corresponding recorded size and digest. Open restored traffic only after inventory validation. Never rebuild a missing submission from a newer draft or from the current source version.
- Run `python manage.py reconcile_artifacts --limit 100` for a bounded dry-run. A truncated result is a sample. Recover an interrupted upload with the original currently authorized request and bytes. There is no automated purge. After an approved restore of the exact validated bytes for a quarantined object, `--review-id UUID` checks integrity without mutation. A reviewed operator may add `--apply --reason 'review decision'` to promote that one object for a still-writable current assignment. The command records an operator audit. Scanner-dependent file types cannot enter this review path.
- Keep uploads on the WSGI path and enforce an ingress cap and request timeout consistent with the 10 MiB maximum and private storage round trips. Qualification must cover truncated streams, remote timeouts, simultaneous retries, integrity failures and restores with the actual cluster. Neither a scanner nor the live object backend was contacted in WP07. The decoder limits follow the [Pillow security guidance](https://pillow.readthedocs.io/en/stable/handbook/security.html).

## WP08 deadline retention

The shared adapter invokes the fixed owner preparation hook before taking receipt or academic database locks. It verifies each selected ready object's private bytes and records the exact identity, size and SHA-256 as in learner submit. The locked transition rechecks attempt and artifact bindings, including the plot's exact source, then preserves the appropriate schema-1 or schema-2 digest. Deadline retention writes machine audit events correlated to the finalization job. Object bytes and historical artifact pins stay intact.

Missing, corrupt or unavailable objects preserve the draft. Internal metrics count deferred drafts. The deadline worker rechecks private storage after a bounded delay. Restore the exact bytes at the recorded private identity through the approved storage recovery path. A different object or source snapshot cannot substitute for the saved binding.
