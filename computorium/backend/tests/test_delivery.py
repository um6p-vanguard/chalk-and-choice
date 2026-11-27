import json
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from queue import Queue

import pytest
from django.core.management import call_command
from django.db import close_old_connections, connection, connections, transaction
from django.db.migrations.executor import MigrationExecutor
from django.utils import timezone

from foundation.authoring import MODELS, digest, manifest, public_version
from foundation.delivery import delivery_command, effective_policy
from foundation.delivery_models import (
    Accommodation, AssessmentRelease, Audience, AudienceTarget, OfferingContentBinding,
    ReleaseRecipient, ReleaseRevision,
)
from foundation.errors import ServiceError
from foundation.models import (
    AuditEvent, CourseAdministration, CourseOffering, CurriculumAuthorGrant, Enrollment,
    GroupMembership, LearnerSet, Principal, TeachingAssignment,
)
from foundation.services import change_enrollment, provision_member
from .conftest import identity, uid
from .test_authoring import body, sign
from .test_constraints import rejected

PREFIX = "/computorium-api/api/v1/"
ASSIGNED = PREFIX + "assigned-releases/"


@pytest.fixture
def source(academics, settings):
    settings.DEBUG = True
    settings.ALLOW_SYNTHETIC_DATA = True
    call_command("loaddata", "administration_demo", verbosity=0)
    call_command("seed_authoring")
    call_command("seed_outcomes")


@pytest.fixture
def delivered(source):
    call_command("seed_delivery")
    return AssessmentRelease.objects.get(release_key="binary-newton-101")


def delivery_url(offering):
    return PREFIX + f"offerings/{offering.pk}/delivery/"


def release_url(release):
    return delivery_url(release.offering) + f"releases/{release.pk}/"


def act(offering, operation, target=None, *, actor=1005, recipient=None, **fields):
    return delivery_command(
        Principal.objects.get(pk=actor), offering.pk, operation,
        {"request_id": uuid.uuid4(), "reason": "Approved synthetic delivery", **fields}, target, recipient,
    )


def schedule(release, **changes):
    values = {key: getattr(release, key) for key in (
        "visible_from", "opens_at", "closes_at", "duration_seconds", "attempt_limit",
        "cooldown_seconds", "grade_policy", "feedback_at",
    )}
    return {**values, **changes}


def new_draft(release, key="another-draft"):
    receipt = act(release.offering, "audience.create", name="Explicit section A",
                  targets=[{"kind": "section", "id": release.offering.sections.get(code="A").pk}])
    draft = act(release.offering, "release.create", release_key=key, content_binding_id=release.content_binding_id,
                assessment_version_id=release.assessment_version_id, audience_id=receipt["id"], **schedule(release))
    return AssessmentRelease.objects.get(pk=draft["id"])


def verify_goldens():
    for name in ("wp03_golden.json", "wp04_golden.json"):
        for vector in json.loads(Path(__file__).with_name(name).read_text()):
            kind = vector.get("kind", "compositions")
            row = MODELS[kind].objects.get(pk=vector["id"])
            assert row.digest == digest(manifest(row, kind)) == vector["digest"]
            assert public_version(row, kind)["public_digest"] == vector["public_digest"]


def login(read, pk):
    read.return_value = json.dumps(identity(pk, **({"email": f"fixture-{pk}@computorium.example"} if pk in (1006, 1007) else {})))


def test_reused_published_versions_multi_enrollment_and_privacy(delivered, api):
    first = delivered
    second = AssessmentRelease.objects.get(release_key="binary-newton-201")
    legacy = AssessmentRelease.objects.get(release_key="binary-newton-legacy")
    assert first.assessment_version_id == second.assessment_version_id
    assert first.content_binding.content_version_id != second.content_binding.content_version_id
    assert legacy.content_binding.content_version.manifest_version == 1
    client, read = api
    rows = client.get(ASSIGNED).json()
    assert {row["id"] for row in rows["results"]} == {str(first.pk), str(second.pk)}
    detail = client.get(ASSIGNED + f"{first.pk}/")
    assert detail.status_code == 200 and detail.json()["available_to_take"] is False
    for marker in ("marking", "digest", "tests", "reason_code", "approved_by", "recipients", "1.414213"):
        assert marker not in detail.content.decode()
    assert client.get(ASSIGNED + f"{legacy.pk}/").status_code == 404
    assert client.get(release_url(first) + "recipients/").status_code == 403
    act(first.offering, "release.update", first.pk, expected_revision=first.revision,
        **schedule(first, attempt_limit=3))
    second.refresh_from_db()
    assert second.revision == 2 and second.attempt_limit == 2
    act(first.offering, "release.cancel", first.pk, expected_revision=3)
    assert client.get(ASSIGNED + f"{first.pk}/").status_code == 404
    act(first.offering, "release.archive", first.pk, expected_revision=4)
    assert client.get(ASSIGNED + f"{first.pk}/").status_code == 404
    login(read, 1004)
    assert client.get(ASSIGNED).json()["count"] == 1
    verify_goldens()


def test_union_snapshot_add_transfer_group_revoke_and_no_regrant(delivered, api):
    r = delivered
    client, read = sign(api)
    preview = delivery_url(r.offering) + f"audiences/{r.audience_id}/preview/"
    assert client.get(preview).json()["count"] == 1
    assert r.recipients.count() == 1
    group = GroupMembership.objects.get(group__code="TEAM-A", enrollment__principal_id=1001)
    group.revoked_at = timezone.now()
    group.revision += 1
    group.save()
    actor = Principal.objects.get(pk=1005)
    section_a = r.offering.sections.get(code="A")
    section_b = r.offering.sections.get(code="B")
    original = r.recipients.get()
    change_enrollment(original.enrollment_id, actor=actor, section=section_b, reason="Synthetic transfer")
    newcomer = Enrollment.objects.create(offering=r.offering, principal_id=1003)
    change_enrollment(newcomer.pk, actor=actor, section=section_a, reason="Synthetic enrollment")
    assert r.recipients.count() == 1 and client.get(preview).json()["count"] == 1
    login(read, 1001)
    assert client.get(ASSIGNED + f"{r.pk}/").json()["assigned_section"] == "A"
    login(read, 1003)
    assert client.get(ASSIGNED + f"{r.pk}/").status_code == 404
    act(r.offering, "release.add", r.pk, expected_revision=2)
    added = r.recipients.get(enrollment=newcomer)
    assert added.assigned_revision == 3
    assert client.get(ASSIGNED + f"{r.pk}/").status_code == 200
    act(r.offering, "release.revoke", r.pk, recipient=added.pk, expected_revision=3)
    with pytest.raises(ServiceError, match="no new eligible"):
        act(r.offering, "release.add", r.pk, expected_revision=4)
    assert r.recipients.count() == 2 and client.get(ASSIGNED + f"{r.pk}/").status_code == 404
    change_enrollment(original.enrollment_id, actor=actor, status="withdrawn", reason="Synthetic withdrawal")
    login(read, 1001)
    assert client.get(ASSIGNED + f"{r.pk}/").status_code == 404


def test_staff_roles_and_nested_scope(delivered, api):
    r = delivered
    client, read = sign(api)
    base = delivery_url(r.offering)
    alternate = AssessmentRelease.objects.get(release_key="binary-newton-201")
    child = alternate.recipients.get(enrollment__principal_id=1001)
    assert client.get(release_url(r) + f"recipients/{child.pk}/").status_code == 404
    assert client.post(release_url(r) + f"recipients/{child.pk}/revoke/", body(expected_revision=2), format="json").status_code == 404
    login(read, 1002)
    assert client.get(base + "releases/").json()["count"] == 1
    assert client.get(base + "sets/").json()["count"] == 0
    assert client.get(PREFIX + f"authoring/courses/{r.offering.course_id}/curricula/{r.assessment_version.curriculum_id}/assessments/{r.assessment_version_id}/marking/").status_code == 200
    CurriculumAuthorGrant.objects.filter(principal_id=1002).update(revoked_at=timezone.now())
    assert client.get(PREFIX + f"authoring/courses/{r.offering.course_id}/curricula/{r.assessment_version.curriculum_id}/assessments/{r.assessment_version_id}/marking/").status_code == 404
    assert client.get(release_url(r)).status_code == 200
    login(read, 1006)
    assert client.get(base + f"audiences/{r.audience_id}/preview/").status_code == 404
    assert client.get(base + "releases/").json()["count"] == 1
    assert client.post(base + "audiences/", body(name="Outside scope", targets=[{"kind":"section", "id":str(r.offering.sections.get(code="A").pk)}]), format="json").status_code == 404
    assert client.post(base + "audiences/", body(name="Whole", targets=[{"kind":"whole"}]), format="json").status_code == 403
    login(read, 1007)
    assert client.get(PREFIX + "mentor-releases/").json()["count"] == 1
    assert client.get(base + "releases/").status_code == 403
    for role in ("grader", "teaching_assistant"):
        TeachingAssignment.objects.create(offering=r.offering, principal_id=1003, role=role)
    CurriculumAuthorGrant.objects.create(curriculum=r.assessment_version.curriculum, principal_id=1003, role="publisher")
    login(read, 1003)
    assert client.get(base + "releases/").status_code == 403
    assert client.post(base + "bindings/", body(content_version_id=str(r.content_binding.content_version_id)), format="json").status_code == 403
    login(read, 1002)
    provision_member(1002, "educator@computorium.example", "Educator", "participant", True)
    assert client.get(release_url(r)).status_code == 404


def test_foreign_relational_guards_and_frozen_history(delivered, api):
    r = delivered
    foreign = AssessmentRelease.objects.get(release_key="binary-newton-201")
    legacy = AssessmentRelease.objects.get(release_key="binary-newton-legacy")
    client, _ = sign(api)
    base = delivery_url(r.offering)
    assert client.post(base + "bindings/", body(content_version_id=str(foreign.content_binding.content_version_id)), format="json").status_code == 404
    draft = new_draft(r)
    policy = {key: value.isoformat() if hasattr(value, "isoformat") else value for key, value in schedule(r).items()}
    assert client.post(base + "releases/", body(release_key="wrong-assessment", audience_id=str(draft.audience_id),
        content_binding_id=str(r.content_binding_id), assessment_version_id=str(legacy.assessment_version_id), **policy), format="json").status_code == 404
    assert client.patch(base + f"audiences/{r.audience_id}/", body(expected_revision=2, name="Edited", targets=[{"kind":"whole"}]), format="json").status_code == 409
    rejected(lambda: OfferingContentBinding.objects.create(offering=r.offering, content_version=foreign.content_binding.content_version, approved_by_id=1005))
    rejected(lambda: AssessmentRelease.objects.create(offering=r.offering, content_binding=r.content_binding, audience=draft.audience,
            assessment_version=legacy.assessment_version, created_by_id=1005, release_key="foreign", **schedule(r)))
    rejected(lambda: AudienceTarget.objects.create(audience=draft.audience, offering=r.offering, section=foreign.offering.sections.get()))
    rejected(lambda: AudienceTarget.objects.create(audience=draft.audience, offering=r.offering))
    rejected(lambda: Audience.objects.create(offering=r.offering, name="Empty", created_by_id=1005))
    rejected(lambda: ReleaseRevision.objects.filter(release=r,number=1).update(reason="Rewrite"))
    rejected(lambda: r.recipients.update(revoked_at=timezone.now(), revision=2))
    rejected(lambda: ReleaseRecipient.objects.filter(release=r).update(enrollment=foreign.recipients.get(enrollment__principal_id=1001).enrollment))
    rejected(lambda: AssessmentRelease.objects.filter(pk=r.pk).update(audience=foreign.audience))
    rejected(lambda: OfferingContentBinding.objects.filter(pk=r.content_binding_id).delete())
    def mutate_frozen_selector():
        with connection.cursor() as cursor:
            cursor.execute("DELETE FROM foundation_audiencetarget WHERE audience_id=%s", (r.audience_id,))
    rejected(mutate_frozen_selector)
    assert r.audience.targets.count() == 2


@pytest.mark.parametrize("changes", [
    {"targets":[]}, {"targets":[{"kind":"whole","id":"invalid"}]}, {"targets":[{"kind":"cohort"}]},
])
def test_explicit_audience_grammar(delivered, api, changes):
    client, _ = sign(api)
    assert client.post(delivery_url(delivered.offering) + "audiences/", body(name="Invalid", **changes), format="json").status_code == 422


def test_typed_schedule_offset_window_and_get_has_no_side_effects(delivered, api):
    r = delivered
    client, _ = sign(api)
    url = release_url(r)
    policy = {**schedule(r), "expected_revision":2}
    for change in (
        {"opens_at":"2026-11-01T01:30:00"}, {"opens_at":"2026-02-30T12:00:00Z"},
        {"closes_at":"2025-01-01T00:00:00Z"}, {"duration_seconds":0}, {"attempt_limit":True},
        {"attempt_limit":0}, {"cooldown_seconds":-1}, {"grade_policy":"unknown"},
        {"feedback_at":"2025-01-01T00:00:00Z"},
    ):
        assert client.patch(url, body(**{**policy, **change}), format="json").status_code == 422
    valid = client.patch(url, body(**{**policy, "opens_at":"2026-11-01T01:30:00-04:00"}), format="json")
    assert valid.status_code == 200, valid.content
    r.refresh_from_db()
    assert r.opens_at.isoformat() == "2026-11-01T05:30:00+00:00"
    at = AuditEvent.objects.count()
    for suffix in ("","recipients/","revisions/"):
        assert client.get(url + suffix).status_code == 200
    assert r.revisions.count() == 3 and AuditEvent.objects.count() == at
    assert client.patch(url, body(**policy), format="json").status_code == 409


def test_accommodation_history_and_effective_learner_projection(delivered, api):
    r = delivered
    p = r.recipients.get()
    client, read = sign(api)
    url = release_url(r) + f"recipients/{p.pk}/"
    fields = {"extra_seconds":600, "deadline_extension_seconds":1800, "extra_attempts":1, "reason_code":"accessibility"}
    first = client.post(url + "accommodations/", body(expected_revision=2, **fields), format="json")
    assert first.status_code == 200, first.content
    old = first.json()["accommodation_id"]
    assert client.post(url + "accommodations/", body(expected_revision=3,supersedes_id=old,**{**fields,"extra_seconds":599}), format="json").status_code == 422
    assert client.post(url + "accommodations/", body(expected_revision=3,supersedes_id=old,**{**fields,"extra_attempts":9000}), format="json").status_code == 422
    assert client.post(url + "accommodations/", body(expected_revision=3,supersedes_id=old,**{**fields,"extra_seconds":900}), format="json").status_code == 200
    assert p.accommodations.count() == 2
    settings = client.get(url).json()
    assert settings["effective_policy"]["duration_seconds"] == 4500
    assert "reason_code" not in str(settings)
    alternate = AssessmentRelease.objects.get(release_key="binary-newton-201").recipients.get(enrollment__principal_id=1001)
    rejected(lambda: Accommodation.objects.create(offering=alternate.offering, recipient=alternate, supersedes_id=old,
        approved_by_id=1005, reason_code="approved_extension", extra_seconds=1200))
    rejected(lambda: Accommodation.objects.filter(pk=old).delete())
    login(read,1001)
    assert client.post(url + "accommodations/", body(expected_revision=4,**fields), format="json").status_code == 403
    learner = client.get(ASSIGNED + f"{r.pk}/")
    assert learner.json()["attempt_limit"] == 3 and "accessibility" not in learner.content.decode()
    provision_member(1001, "learner@computorium.example", "Learner", "participant", False)
    assert client.get(ASSIGNED).status_code == 403
    read.side_effect = ServiceError("auth_unavailable", "Authentication is temporarily unavailable.", 503)
    assert client.get(ASSIGNED).status_code == 503


@pytest.mark.parametrize("operation", ["audience.update", "release.update", "release.add", "release.revoke", "revoke-grant"])
def test_publication_and_revisions_wait_on_offering_lock(delivered, operation):
    initial = delivered
    draft = new_draft(initial)
    actor = Principal.objects.get(pk=1005)
    target = draft if operation in ("audience.update","revoke-grant") else initial
    candidate = Queue()
    request_id = uuid.uuid4()
    worker_op = "release.distribute" if target == draft else "release.update"
    worker_actor = 1005 if target == draft else 1002
    if operation == "release.add":
        worker_op = "release.revoke"
        newcomer = Enrollment.objects.create(offering=target.offering, principal_id=1003)
        change_enrollment(newcomer.pk, actor=actor, section=target.offering.sections.get(code="A"), reason="Enroll newcomer")

    def writer():
        close_old_connections()
        try:
            with connection.cursor() as c:
                c.execute("SELECT pg_backend_pid()")
                candidate.put(c.fetchone()[0])
            fields = {"expected_revision":target.revision, "request_id":request_id}
            if worker_op == "release.distribute":
                fields["expected_audience_revision"] = 1
            elif worker_op == "release.update":
                fields.update(schedule(target, attempt_limit=4))
            else:
                fields["recipient"] = target.recipients.get().pk
            try:
                return act(target.offering,worker_op,target.pk,actor=worker_actor,**fields)
            except ServiceError as exc:
                return exc.status_code
        finally:
            connections.close_all()

    with ThreadPoolExecutor(max_workers=1) as pool:
        with transaction.atomic():
            CourseOffering.objects.select_for_update().get(pk=target.offering_id)
            pending = pool.submit(writer)
            pid = candidate.get(timeout=5)
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                with connection.cursor() as c:
                    c.execute("SELECT cardinality(pg_blocking_pids(%s))>0", [pid])
                    if c.fetchone()[0]:
                        break
                time.sleep(0.02)
            else:
                pytest.fail("Concurrent writer never waited on the offering row")
            if operation == "revoke-grant":
                CourseAdministration.objects.filter(principal=actor,course_id=target.offering.course_id).update(revoked_at=timezone.now())
            elif operation == "audience.update":
                act(target.offering,operation,target.audience_id,actor=1002,expected_revision=1,
                    name="Revised selection",targets=[{"kind":"section","id":target.offering.sections.get(code="A").pk}])
            elif operation == "release.update":
                act(target.offering,operation,target.pk,expected_revision=2,**schedule(target,attempt_limit=5))
            elif operation == "release.add":
                assert act(target.offering,operation,target.pk,expected_revision=2)["added_count"] == 1
            else:
                act(target.offering,operation,target.pk,expected_revision=2,recipient=target.recipients.get().pk)
        assert pending.result(timeout=8) == (403 if operation=="revoke-grant" else 409)
    assert not AuditEvent.objects.filter(request_id=request_id).exists()


def test_distribution_replay_and_no_partial_effects(delivered, api):
    r = new_draft(delivered)
    client, _ = sign(api)
    url = release_url(r)
    payload = body(expected_revision=1,expected_audience_revision=1)
    first = client.post(url + "distribute/", payload, format="json")
    assert first.status_code == 200, first.content
    assert client.post(url + "distribute/", payload, format="json").json() == first.json()
    assert client.post(url + "distribute/", {**payload,"reason":"Changed"}, format="json").status_code == 409
    assert r.recipients.count() == 1 and r.revisions.count() == 2
    assert AuditEvent.objects.filter(request_id=payload["request_id"]).count() == 1
    r.refresh_from_db()
    assert client.post(url + "add/", body(expected_revision=2), format="json").status_code == 409
    r.refresh_from_db()
    assert r.revision == 2 and r.revisions.count() == 2


def test_populated_wp04_upgrade_keeps_academics_and_eight_goldens(source):
    latest = [("foundation", "0011_delivery_guards")]
    previous = [("foundation", "0009_outcome_guards")]
    before = list(Enrollment.objects.order_by("pk").values())
    executor = MigrationExecutor(connection)
    try:
        executor.migrate(previous)
        verify_goldens()
        MigrationExecutor(connection).migrate(latest)
        assert before == list(Enrollment.objects.order_by("pk").values())
        assert not AssessmentRelease.objects.exists()
        verify_goldens()
        assert not MigrationExecutor(connection).migration_plan(latest)
    finally:
        cleanup = MigrationExecutor(connection)
        cleanup.migrate(cleanup.loader.graph.leaf_nodes())


def test_learner_set_union_overlap_and_empty_distribution_rollback(delivered, api):
    r = delivered
    client, _ = sign(api)
    section_a = r.offering.sections.get(code="A")
    selector_set = LearnerSet.objects.get(offering=r.offering)
    request = body(name="Explicit union", targets=[
        {"kind":"section","id":str(section_a.pk)}, {"kind":"learner_set","id":str(selector_set.pk)},
    ])
    created = client.post(delivery_url(r.offering) + "audiences/", request, format="json")
    assert created.status_code == 200
    url = delivery_url(r.offering) + f"audiences/{created.json()['id']}/preview/"
    expected = {r.recipients.get().enrollment_id, *selector_set.members.values_list("enrollment_id", flat=True)}
    assert client.get(url).json()["count"] == len(expected)
    actor = Principal.objects.get(pk=1005)
    change_enrollment(r.recipients.get().enrollment_id, actor=actor, status="withdrawn", reason="Withdraw")
    draft = new_draft(r, "empty-after-withdrawal")
    response = client.post(release_url(draft) + "distribute/", body(expected_revision=1,expected_audience_revision=1), format="json")
    assert response.status_code == 409
    draft.refresh_from_db()
    assert draft.status == "draft" and draft.revision == 1 and draft.audience.frozen_at is None
    assert not draft.recipients.exists() and draft.revisions.count() == 1


def test_scheduled_release_time_derivation_and_audit_guard(delivered, api):
    r = new_draft(delivered, "time-derived")
    now = timezone.now()
    act(r.offering, "release.update", r.pk, expected_revision=1,
        **schedule(r, visible_from=now-timedelta(minutes=1),opens_at=now+timedelta(hours=1),closes_at=now+timedelta(hours=2)))
    command = act(r.offering, "release.distribute", r.pk, expected_revision=2,expected_audience_revision=1)
    assert command["status"] == "scheduled"
    r.refresh_from_db()
    assert effective_policy(r, now=now)[0]["window"] == "upcoming"
    assert effective_policy(r, now=now+timedelta(minutes=90))[0]["window"] == "open"
    assert effective_policy(r, now=now+timedelta(hours=3))[0]["window"] == "closed"
    assert AssessmentRelease.objects.get(pk=r.pk).status == "scheduled" and r.revisions.count() == 3

    def unaudited_revision():
        r.revision = 4
        r.save()
        ReleaseRevision.objects.create(
            release=r, offering=r.offering, audience=r.audience, number=4, actor_id=1005,
            reason="No audit entry", status=r.status, **schedule(r),
        )
    rejected(unaudited_revision)
    client, _ = sign(api)
    payload = body(expected_revision=3)
    assert client.post(release_url(r)+"open/",payload,format="json").status_code == 409
    credentials = dict(client._credentials)
    client.credentials(**{**credentials, "HTTP_ORIGIN":"http://foreign.invalid"})
    assert client.post(release_url(r)+"close/",payload,format="json").status_code == 403
    client.credentials(**credentials)
    assert client.post(release_url(r)+"close/",payload,format="json").status_code == 200
    assert r.revisions.count() == 4
