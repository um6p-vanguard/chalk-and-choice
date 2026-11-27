"""Scoped staging, immutable pins and private object verification."""
import uuid
from contextlib import contextmanager

from django.db import transaction
from django.db.models import Count, Sum
from django.utils import timezone

from .administration import missing
from .artifact_policy import CODE_KINDS, OFFERING_COUNT, OFFERING_LIMIT, PART_COUNT, invalid, prepare, profile
from .artifact_storage import InvalidObject, MissingObject, storage, unavailable, verified_stream
from .content_contracts import digest
from .errors import ServiceError
from .models import Artifact, AuditEvent, Principal

READY = ("ready", "retained")
SLOTS = ("source_artifact", "artifact")


def conflict(message, code="artifact_conflict"):
    raise ServiceError(code, message, 409)


def attempt_for(actor, release_id, attempt_id):
    from .attempts import learner_recipient
    recipient = learner_recipient(actor, release_id)
    attempt = missing(recipient.attempts.select_related("release", "enrollment"), pk=attempt_id, release_id=release_id)
    return attempt


def locked_attempt(actor, release_id, attempt_id):
    from .attempts import resolve_locked
    principal = Principal.objects.select_for_update(no_key=True).filter(pk=actor.pk, local_active=True).first()
    if principal is None:
        raise ServiceError("service_access_required", "Your account has no active service access.", 403)
    release, recipient, _ = resolve_locked(principal, release_id)
    attempt = missing(recipient.attempts.select_for_update(), pk=attempt_id, release=release)
    return principal, release, attempt


def metadata(row):
    value = {"id": str(row.pk), "state": row.state, "purpose": row.purpose}
    if row.state in READY:
        value.update(display_name=row.display_name, byte_size=row.byte_size, sha256=row.sha256, media_type=row.media_type)
        if row.bound_source_id:
            value.update(source_artifact_id=str(row.bound_source_id), source_sha256=row.source_sha256)
    return value


def descriptor(row):
    value = {
        "id": str(row.pk), "sha256": row.sha256, "byte_size": row.byte_size,
        "media_type": row.media_type, "purpose": row.purpose,
    }
    if row.bound_source_id:
        value.update(source_artifact_id=str(row.bound_source_id), source_sha256=row.source_sha256)
    return value


def artifact_scope(attempt):
    return Artifact.objects.filter(scope_kind="delivery", offering_id=attempt.offering_id,
                                   attempt=attempt, enrollment_id=attempt.enrollment_id)


def scoped_artifact(attempt, artifact_id, part_id=None):
    query = artifact_scope(attempt)
    if part_id is not None:
        query = query.filter(task_part_id=part_id)
    return missing(query, pk=artifact_id)


def source_for(attempt, part_id, source_id, purpose):
    if (purpose == "plot") != bool(source_id):
        invalid("A plot requires exactly one source snapshot. Other uploads do not take a source ID.")
    if source_id is None:
        return None
    source = scoped_artifact(attempt, source_id, part_id)
    if source.state != "ready" or source.purpose != "source":
        conflict("Use the ready source for this exact plot question.")
    return source


def record(row, actor, action, *, reason=None, operator="", machine_actor="", request_id=None):
    course_id = row.offering.course_id if row.offering_id else None
    AuditEvent.objects.create(
        actor=actor, operator=operator, machine_actor=machine_actor, request_id=request_id,
        course_id=course_id, offering_id=row.offering_id,
        target_type="Artifact", target_id=str(row.pk), action=f"artifact.{action}",
        reason=reason or f"Private artifact {action}.",
        changes={"result": {"id": str(row.pk), "revision": row.revision, "state": row.state}},
    )


@transaction.atomic
def reserve(actor, release_id, attempt_id, data, selected, prepared, fingerprint):
    from .attempts import ensure_writable
    principal, release, attempt = locked_attempt(actor, release_id, attempt_id)
    old = artifact_scope(attempt).filter(request_id=data["request_id"]).first()
    if old:
        if old.fingerprint != fingerprint:
            conflict("The upload request ID was already used with different content or metadata.", "request_conflict")
        if old.state != "pending":
            return old
    ensure_writable(attempt, release, timezone.now())
    source = source_for(attempt, data["task_part_id"], data.get("source_artifact_id"), data["purpose"])
    if old:
        return old

    owned = Artifact.objects.filter(owner=principal, offering_id=attempt.offering_id)
    usage = owned.aggregate(size=Sum("byte_size", default=0), count=Count("pk"))
    if (usage["size"]+prepared.byte_size > OFFERING_LIMIT or usage["count"] >= OFFERING_COUNT
        or artifact_scope(attempt).filter(task_part_id=data["task_part_id"]).count() >= PART_COUNT):
        raise ServiceError("artifact_quota", "This learner or question has reached its artifact storage limit.", 429)

    identity = uuid.uuid5(attempt.pk, str(data["request_id"]))
    created = Artifact.objects.create(
        id=identity, storage_key=uuid.uuid4().hex, offering_id=attempt.offering_id, enrollment_id=attempt.enrollment_id,
        attempt=attempt, task_part_id=data["task_part_id"], owner=principal, purpose=data["purpose"],
        display_name=selected.name, media_type=selected.media_type, byte_size=prepared.byte_size,
        sha256=prepared.sha256, raw_sha256=prepared.raw_sha256, request_id=data["request_id"], fingerprint=fingerprint,
        bound_source=source, source_sha256=source.sha256 if source else "",
    )
    record(created, principal, "pending")
    return created


@transaction.atomic
def finish(actor, release_id, attempt_id, artifact_id, state, *, review_reason=None):
    from .attempts import ensure_writable
    principal, release, attempt = locked_attempt(actor, release_id, attempt_id)
    row = missing(artifact_scope(attempt).select_for_update(), pk=artifact_id)
    if review_reason:
        if row.state != "quarantined":
            conflict("Only quarantined objects can be reviewed.")
    elif row.state != "pending":
        return row

    ensure_writable(attempt, release, timezone.now())
    if row.bound_source_id:
        source_for(attempt, row.task_part_id, row.bound_source_id, row.purpose)
    row.state = state
    row.completed_at = timezone.now()
    row.revision += 1
    row.save(update_fields=["state", "completed_at", "revision", "updated_at"])
    if review_reason:
        record(row, None, "reviewed", reason=review_reason, operator="artifact-recovery")
    else:
        record(row, principal, state)
    return row


def upload(actor, release_id, attempt_id, data, encoded_name, mime_hint, stream_factory, length):
    from .attempts import ensure_writable
    attempt = attempt_for(actor, release_id, attempt_id)
    part = missing(attempt.assessment_version.parts.select_related("question_version"), pk=data["task_part_id"])
    existing = artifact_scope(attempt).filter(request_id=data["request_id"]).first()
    if existing is None or existing.state == "pending":
        ensure_writable(attempt, attempt.release, timezone.now())
    selected = profile(part.question_version, data["purpose"], encoded_name, mime_hint)
    source = source_for(attempt, part.pk, data.get("source_artifact_id"), data["purpose"]) if (
        data["purpose"] != "plot" or existing is None or existing.state == "pending"
    ) else None
    backend = storage()
    if source:
        with stream_for(source, backend):
            pass
    captured = prepare(stream_factory(), length, selected, data["purpose"])
    fingerprint = digest({
        "part": str(part.pk), "purpose": data["purpose"], "name": selected.name, "media_type": selected.media_type,
        "raw_sha256": captured.raw_sha256, "source": str(data.get("source_artifact_id") or ""),
    })
    try:
        row = reserve(actor, release_id, attempt_id, data, selected, captured, fingerprint)
        if row.state == "pending":
            if captured.sha256 != row.sha256 or captured.byte_size != row.byte_size:
                conflict("The validated stored bytes differ from the pending reservation. Ask for artifact review.")
            backend.create(row.storage_key, captured.stream, row.byte_size)
            try:
                with verified_stream(backend, row):
                    pass
                state = "ready"
            except InvalidObject:
                state = "quarantined"
            except MissingObject:
                raise unavailable() from None
            row = finish(actor, release_id, attempt_id, row.pk, state)
        return metadata(row)
    finally:
        captured.stream.close()


def binding_values(attempt, part, value):
    kind = part.question_version.kind
    expected = (
        ("source_artifact_id",) if kind in CODE_KINDS
        else ("artifact_id",) if kind == "file_artifact"
        else ("source_artifact_id", "artifact_id")
    )
    if type(value) is not dict or set(value) != set(expected):
        invalid("Provide the exact published artifact slots.")
    objects = {}
    for slot in expected:
        try:
            raw = value[slot]
            if type(raw) is not str or str(uuid.UUID(raw)) != raw:
                raise ValueError
            obj = scoped_artifact(attempt, raw, part.pk)
        except (TypeError, ValueError):
            invalid("Use canonical artifact UUIDs.")
        if obj.state != "ready":
            conflict("Only ready artifacts can be saved.")
        objects[slot.removesuffix("_id")] = obj

    source, stored = objects.get("source_artifact"), objects.get("artifact")
    if source and source.purpose != "source":
        invalid("This slot needs a source artifact.")
    if kind == "file_artifact" and stored.purpose != "file_response":
        invalid("This slot needs a file response.")
    if kind == "plot_artifact" and (stored.purpose != "plot" or stored.bound_source_id != source.pk or stored.source_sha256 != source.sha256):
        conflict("The PNG belongs to a different source snapshot. Upload a matching PNG.", "stale_plot")
    return objects


@contextmanager
def stream_for(row, backend=None):
    try:
        with verified_stream(backend or storage(), row) as stream:
            yield stream
    except MissingObject:
        raise ServiceError("artifact_missing", "The stored artifact is unavailable. Ask for artifact review.", 503) from None
    except InvalidObject:
        conflict("The stored artifact failed integrity verification. Ask for artifact review.", "artifact_integrity")


def referenced(rows):
    return {obj.pk: obj for row in rows for name in SLOTS if (obj := getattr(row, name)) is not None}


def integrity_tokens(rows):
    return {(row.pk, row.sha256, row.byte_size) for row in rows}


def prepare_submission(actor, release_id, attempt_id, data):
    """Read immutable object bytes before taking database row locks."""
    from .attempts import ensure_writable
    from .administration import revision
    attempt = attempt_for(actor, release_id, attempt_id)
    replay = AuditEvent.objects.filter(actor=actor, request_id=data["request_id"])
    if replay.exists():
        return set()
    ensure_writable(attempt, attempt.release, timezone.now())
    revision(attempt, data["expected_revision"])
    linked = referenced(attempt.responses.select_related(*SLOTS)).values()
    if not linked:
        return set()
    backend = storage()
    for row in linked:
        if row.state != "ready":
            if replay.exists():
                return set()
            conflict("Every submitted artifact must be ready.")
        with stream_for(row, backend):
            pass
    return integrity_tokens(linked)


def retain(attempt, rows, *, machine_actor="", request_id=None):
    for row in sorted(rows, key=lambda item: str(item.pk)):
        row.state = "retained"
        row.revision += 1
        row.save(update_fields=["state", "revision", "updated_at"])
        actor = None if machine_actor else attempt.enrollment.principal
        record(row, actor, "retained", machine_actor=machine_actor, request_id=request_id)
