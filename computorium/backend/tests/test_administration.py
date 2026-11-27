import json
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Barrier

import pytest
from django.db import IntegrityError, close_old_connections, connection, transaction
from django.utils import timezone

from foundation.administration import command
from foundation.errors import ServiceError
from foundation.models import (AuditEvent, Cohort, CohortMembership, CourseAdministration, Enrollment, EnrollmentPeriod,
    GroupMembership, LearnerSet, LearnerSetMember, MentorAssignment, Principal, ServiceMembership, StudyGroup, TeachingAssignment)
from foundation.services import provision_member
from .conftest import identity, uid
from .test_constraints import rejected

ROOT = "/computorium-api/api/v1/"
O = uid("offering:comp101:fall2026")
OTHER = uid("offering:comp201:fall2026")
A = uid("section:comp101:fall2026:A")
B = uid("section:comp101:fall2026:B")
E = uid("enrollment:1001:comp101:fall2026")


def payload(**kwargs):
    return {"request_id": str(uuid.uuid4()), "reason": "Approved synthetic administration", **kwargs}


def signed(api, principal=1005):
    client, read = api
    read.return_value = json.dumps(identity(principal))
    token = client.get(ROOT+"context/").json()["csrf_token"]
    client.credentials(HTTP_ORIGIN="http://testserver", HTTP_X_CSRFTOKEN=token)
    return client, read


def path(suffix, offering=O):
    return ROOT+f"offerings/{offering}/{suffix}"


def group(section=A):
    return StudyGroup.objects.create(offering_id=O, section_id=section, code="G-A", title="Algorithms study")


def test_admin_metadata_sections_roster_and_audit_are_a_vertical_workflow(api):
    client, _ = signed(api)
    detail = client.get(path("" )).json()
    res = client.patch(path("metadata/"), payload(expected_revision=detail["revision"], term="fall-updated"), format="json")
    assert res.status_code == 200
    section = client.post(path("sections/"), payload(code="C", title="Section C"), format="json")
    assert section.status_code == 200
    key = section.json()["id"]
    assert client.patch(path(f"sections/{key}/metadata/"), payload(expected_revision=1, title="Section C revised"), format="json").status_code == 200
    assert client.get(path("roster/")).json()["count"] == 2
    assert client.get(path("audit/")).json()["count"] == 4  # includes the fixture's explicit first-owner audit


@pytest.mark.parametrize("principal", [1001, 1002, 1003])
def test_no_service_role_central_role_or_self_identity_confers_admin(api, principal):
    client, read = signed(api, principal)
    read.return_value = json.dumps(identity(principal, role="SuperUser"))
    assert client.post(path("sections/"), payload(code="ILLEGAL", title="Must not create"), format="json").status_code == 404
    assert not AuditEvent.objects.filter(action="section.create").exists()


def test_service_admin_without_course_grant_cannot_read_roster_or_self_grant(api):
    client, _ = signed(api, 1003)
    ServiceMembership.objects.filter(principal_id=1003).update(role="service_admin")
    assert client.get(path("roster/")).status_code == 404
    assert client.post(path("staff/"), payload(principal_id=1003, role="instructor"), format="json").status_code == 404
    assert client.get(ROOT+"cohorts/").status_code == 200


def test_teacher_section_filter_counts_history_and_write_denial(api):
    client, _ = signed(api, 1002)
    assert client.get(path("roster/")).json()["count"] == 1
    assert client.get(path(f"roster/?section={B}&q=Other&page_size=1")).json()["count"] == 0
    assert client.get(path("roster/", OTHER)).status_code == 403  # student there
    assert client.post(path("roster/"), payload(principal_id=1003, section_id=str(B)), format="json").status_code == 404
    assert client.post(path(f"enrollments/{E}/"), payload(expected_revision=1, section_id=str(B), status="active"), format="json").status_code == 404
    assert client.get(path("exports/")).status_code == 404


def test_offering_wide_teacher_has_explicitly_broader_roster(api):
    client, _ = signed(api, 1003)
    TeachingAssignment.objects.create(offering_id=O, principal_id=1003, role="instructor")
    assert client.get(path("roster/")).json()["count"] == 2


def test_staff_grants_validated_scoped_revoked_not_reopened(api):
    client, _ = signed(api)
    assert client.post(path("staff/"), payload(principal_id=1005, role="instructor"), format="json").status_code == 403
    for target in (1001, 987654):
        assert client.post(path("staff/"), payload(principal_id=target, role="grader"), format="json").status_code == 422
    assert client.post(path("staff/"), payload(principal_id=1003, role="grader", section_id=str(uid("section:comp201:fall2026:N"))), format="json").status_code == 404
    assert client.post(path("staff/"), payload(principal_id=1003, role="grader", valid_until=(timezone.now()-timedelta(days=1)).isoformat()), format="json").status_code == 422
    result = client.post(path("staff/"), payload(principal_id=1003, role="grader", section_id=str(B)), format="json")
    assert result.status_code == 200
    key = result.json()["id"]
    revoke = payload(expected_revision=1)
    assert client.post(path(f"staff/{key}/revoke/"), revoke, format="json").status_code == 200
    assert client.post(path(f"staff/{key}/revoke/"), revoke, format="json").status_code == 200
    assert client.post(path(f"staff/{key}/revoke/"), payload(expected_revision=2), format="json").status_code == 409


def test_enroll_transfer_withdraw_reactivate_history_and_retry(api):
    client, _ = signed(api)
    created = client.post(path("roster/"), payload(principal_id=1003, section_id=str(A)), format="json")
    assert created.status_code == 200
    enrollment_id = created.json()["id"]
    rev = created.json()["revision"]
    g = group()
    enrollment = Enrollment.objects.get(pk=enrollment_id)
    gm = GroupMembership.objects.create(offering_id=O, group=g, enrollment=enrollment)
    req = payload(expected_revision=rev, section_id=str(B), status="active")
    transferred = client.post(path(f"enrollments/{enrollment_id}/"), req, format="json")
    assert transferred.status_code == 200
    assert client.post(path(f"enrollments/{enrollment_id}/"), req, format="json").json() == transferred.json()
    gm.refresh_from_db()
    assert gm.revoked_at is not None and gm.valid_until is not None
    for state in ("withdrawn", "active"):
        rev = transferred.json()["revision"]
        transferred = client.post(path(f"enrollments/{enrollment_id}/"), payload(expected_revision=rev, section_id=str(B), status=state), format="json")
        assert transferred.status_code == 200
    periods = list(EnrollmentPeriod.objects.filter(enrollment_id=enrollment_id).order_by("valid_from"))
    assert len(periods) == 4 and periods[0].section_id == A
    assert all(a.valid_until == b.valid_from for a,b in zip(periods, periods[1:]))
    assert periods[-1].valid_until is None
    assert client.post(path("roster/"), payload(principal_id=1003), format="json").status_code == 409


def test_new_section_teacher_never_sees_old_section_period(api):
    client, read = signed(api)
    TeachingAssignment.objects.create(offering_id=O, section_id=B, principal_id=1003, role="instructor")
    rev = Enrollment.objects.get(pk=E).revision
    assert client.post(path(f"enrollments/{E}/"), payload(expected_revision=rev, section_id=str(B), status="active"), format="json").status_code == 200
    read.return_value = json.dumps(identity(1003))
    rows = client.get(path(f"enrollments/{E}/")).json()
    assert rows["count"] == 1 and rows["results"][0]["section_id"] == str(B)
    assert "reason" not in rows["results"][0]


def test_failed_transfer_and_reused_id_leave_no_partial_mutations(api):
    client, _ = signed(api)
    before = (EnrollmentPeriod.objects.count(), AuditEvent.objects.count())
    result = client.post(path(f"enrollments/{E}/"), payload(expected_revision=999, status="active", section_id=str(B)), format="json")
    assert result.status_code == 409
    assert before == (EnrollmentPeriod.objects.count(), AuditEvent.objects.count())
    data = payload(code="X", title="X")
    assert client.post(path("sections/"), data, format="json").status_code == 200
    assert client.post(path("sections/"), {**data,"title":"different"}, format="json").status_code == 409


@pytest.mark.parametrize("same_request", [False, True])
def test_simultaneous_transfers_have_one_consistent_history(academics, same_request):
    barrier = Barrier(2)
    actor_id = 1005
    rev = Enrollment.objects.get(pk=E).revision
    request_id = uuid.uuid4()
    def worker(index):
        close_old_connections()
        try:
            actor = Principal.objects.get(pk=actor_id)
            data = {"request_id": request_id if same_request else uuid.uuid4(), "reason":"Concurrent synthetic transfer", "expected_revision":rev, "section_id":B, "status":"active"}
            barrier.wait(timeout=5)
            try:
                return command(actor=actor, offering_id=O, operation="enrollment.transition", resource_id=E, data=data)
            except ServiceError as exc:
                return exc.status_code
        finally:
            close_old_connections()
    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(worker, range(2)))
    assert sum(isinstance(r,dict) for r in results) == (2 if same_request else 1)
    if not same_request:
        assert 409 in results
    assert EnrollmentPeriod.objects.filter(enrollment_id=E).count() == 2
    assert AuditEvent.objects.filter(action="enrollment.transition").count() == 1


def test_group_and_set_database_scope_eligibility_and_history(academics):
    g = group()
    other_enrollment = Enrollment.objects.get(pk=uid("enrollment:1001:comp201:fall2026"))
    rejected(lambda: GroupMembership.objects.create(offering_id=O, group=g, enrollment=other_enrollment))
    own = Enrollment.objects.get(pk=E)
    gm = GroupMembership.objects.create(offering_id=O, group=g, enrollment=own)
    rejected(lambda: GroupMembership.objects.create(offering_id=O, group=g, enrollment=own))
    other_section_enrollment = Enrollment.objects.get(principal_id=1004, offering_id=O)
    rejected(lambda: GroupMembership.objects.create(offering_id=O, group=g, enrollment=other_section_enrollment))
    selected = LearnerSet.objects.create(offering_id=O, name="Explicit learners")
    rejected(lambda: LearnerSetMember.objects.create(offering_id=O, learner_set=selected, enrollment=other_enrollment))
    rejected(lambda: LearnerSetMember.objects.create(offering_id=OTHER, learner_set=selected, enrollment=other_enrollment))
    LearnerSetMember.objects.create(offering_id=O, learner_set=selected, enrollment=own)
    rejected(lambda: GroupMembership.objects.filter(pk=gm.pk).delete())


def test_group_mentor_and_set_api_journey(api):
    client, read = signed(api)
    result = client.post(path("groups/"), payload(code="TEAM", title="Study team", section_id=str(A)), format="json")
    assert result.status_code == 200
    g = result.json()["id"]
    assert client.post(path(f"groups/{g}/members/"), payload(enrollment_id=str(E)), format="json").status_code == 200
    mentor = client.post(path(f"groups/{g}/mentors/"), payload(principal_id=1003, can_review=False), format="json")
    assert mentor.status_code == 200
    selected = client.post(path("learner-sets/"), payload(name="Explicit selection"), format="json").json()["id"]
    assert client.post(path(f"learner-sets/{selected}/members/"), payload(enrollment_id=str(E)), format="json").status_code == 200
    read.return_value = json.dumps(identity(1003))
    assert client.get(path("groups/")).json()["count"] == 1
    assert client.get(path(f"groups/{g}/members/")).json()["count"] == 1
    assert client.get(path("roster/")).status_code == 403
    assert client.post(path(f"groups/{g}/members/"), payload(enrollment_id=str(E)), format="json").status_code == 404
    read.return_value = json.dumps(identity(1005))
    assert client.post(path(f"groups/{g}/mentors/{mentor.json()['id']}/revoke/"), payload(expected_revision=1), format="json").status_code == 200
    read.return_value = json.dumps(identity(1003))
    assert client.get(path(f"groups/{g}/members/")).status_code == 404


@pytest.mark.parametrize("loss", ["downgrade", "disable"])
def test_staff_and_mentor_eligibility_loss_never_revives_grants(academics, loss):
    g = group()
    MentorAssignment.objects.create(offering_id=O, group=g, principal_id=1002, can_review=True)
    CourseAdministration.objects.create(course_id=uid("course:COMP201"), principal_id=1002)
    provision_member(1002,"educator@computorium.example","Educator", "participant" if loss=="downgrade" else "educator", loss!="disable")
    provision_member(1002,"educator@computorium.example","Educator","educator",True)
    for model in (TeachingAssignment, MentorAssignment, CourseAdministration):
        assert model.objects.filter(principal_id=1002).exists()
        assert not model.objects.filter(principal_id=1002, revoked_at__isnull=True).exists()
    assert AuditEvent.objects.filter(action="staff.eligibility_lost").count() == 3
    # A separately authorized new interval works; old rows remain closed.
    TeachingAssignment.objects.create(offering_id=O, section_id=A, principal_id=1002, role="instructor")
    assert TeachingAssignment.objects.filter(principal_id=1002).count() == 2


def test_cohort_membership_grants_neither_service_access_nor_enrollment(api):
    client, read = signed(api)
    cohort = client.post(ROOT+"cohorts/", payload(name="Local synthetic intake", admitting_year=2026), format="json")
    assert cohort.status_code == 200
    cid = cohort.json()["id"]
    Principal.objects.create(auth_user_id=7001, normalized_email="cohort-only@computorium.example", display_name="Cohort only")
    count = Enrollment.objects.count()
    assert client.post(ROOT+f"cohorts/{cid}/members/", payload(principal_id=7001), format="json").status_code == 200
    assert Enrollment.objects.count() == count and not ServiceMembership.objects.filter(principal_id=7001).exists()
    read.return_value = json.dumps(identity(7001, email="cohort-only@computorium.example"))
    assert client.get(ROOT+"context/").status_code == 403


def test_writes_require_csrf_origin_and_reject_actor_fields(api):
    client, read = api
    read.return_value = json.dumps(identity(1005))
    assert client.post(path("sections/"), payload(code="X", title="X"), format="json").status_code == 403
    client, _ = signed(api)
    assert client.post(path("sections/"), payload(code="X", title="X", actor_id=1005), format="json").status_code == 422
    client.credentials(HTTP_ORIGIN="https://foreign.invalid")
    assert client.post(path("sections/"), payload(code="X", title="X"), format="json").status_code == 403


def test_administration_fixture_is_loadable_and_two_courses_are_independent(academics):
    from django.core.management import call_command
    call_command("loaddata", "administration_demo", verbosity=0)
    assert StudyGroup.objects.count() == 2 and MentorAssignment.objects.count() == 1
    assert CourseAdministration.objects.filter(principal_id=1005).count() == 2
    assert Enrollment.objects.filter(principal_id=1007).count() == 0
    assert CohortMembership.objects.count() == 1


def test_failed_database_transaction_rolls_back_transfer_group_close_and_audit(academics):
    g = group()
    gm = GroupMembership.objects.create(offering_id=O, group=g, enrollment_id=E)
    before = AuditEvent.objects.count()
    rev = Enrollment.objects.get(pk=E).revision
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            command(actor=Principal.objects.get(pk=1005), offering_id=O, operation="enrollment.transition", resource_id=E,
                data={"request_id":uuid.uuid4(),"reason":"Rollback test","expected_revision":rev,"section_id":B,"status":"active"})
            # A later actual database failure must undo the whole workflow.
            LearnerSetMember.objects.create(offering_id=O, learner_set=LearnerSet.objects.create(offering_id=OTHER,name="Foreign population"), enrollment_id=E)
    gm.refresh_from_db()
    assert gm.revoked_at is None and gm.valid_until is None
    assert Enrollment.objects.get(pk=E).revision == rev
    assert EnrollmentPeriod.objects.filter(enrollment_id=E).count() == 1
    assert AuditEvent.objects.count() == before


def test_finite_future_grant_and_cohort_overlap_are_database_enforced(academics):
    now = timezone.now()
    first = TeachingAssignment.objects.create(offering_id=O, principal_id=1003, role="grader", valid_from=now+timedelta(days=1), valid_until=now+timedelta(days=3))
    rejected(lambda: TeachingAssignment.objects.create(offering_id=O, principal_id=1003, role="grader", valid_from=now+timedelta(days=2), valid_until=now+timedelta(days=4)))
    provision_member(1003,"unassigned@computorium.example","Unassigned","participant",True)
    provision_member(1003,"unassigned@computorium.example","Unassigned","educator",True)
    first.refresh_from_db()
    assert first.revoked_at is not None  # future grants do not escape the lifecycle rule
    cohort = Cohort.objects.create(name="Local intake")
    CohortMembership.objects.create(cohort=cohort,principal_id=1001,valid_from=now)
    rejected(lambda: CohortMembership.objects.create(cohort=cohort,principal_id=1001,valid_from=now+timedelta(hours=1)))


@pytest.mark.parametrize("future", [False, True])
def test_transfer_terminates_finite_or_future_group_membership(academics, future):
    g = group()
    now = timezone.now()
    membership = GroupMembership.objects.create(offering_id=O, group=g, enrollment_id=E,
        valid_from=now+timedelta(days=1) if future else now,
        valid_until=None if future else now+timedelta(days=2))
    from foundation.services import change_enrollment
    from foundation.models import Section
    change_enrollment(E, actor=Principal.objects.get(pk=1005), section=Section.objects.get(pk=B), reason="Transfer closes every incompatible interval")
    membership.refresh_from_db()
    assert membership.revoked_at is not None


def test_upgrade_preserves_wp01_history_and_closes_preexisting_ineligible_grant(transactional_db):
    from django.db.migrations.executor import MigrationExecutor
    executor = MigrationExecutor(connection)
    latest = executor.loader.graph.leaf_nodes()
    old = [("foundation","0003_preserve_grants")]
    try:
        executor.migrate(old)
        apps = executor.loader.project_state(old).apps
        def model(name): return apps.get_model("foundation",name)
        p = model("Principal").objects.create(auth_user_id=8101,normalized_email="old@computorium.example",display_name="Old fixture")
        m = model("ServiceMembership").objects.create(principal=p,role="educator",status="active",provisioned_by="upgrade-test")
        c = model("Course").objects.create(code="UPGRADE",title="Upgrade preservation")
        o = model("CourseOffering").objects.create(course=c,academic_year=2026,term="fall",starts_at=timezone.now()-timedelta(days=2),ends_at=timezone.now()+timedelta(days=30),timezone="Africa/Casablanca")
        grant = model("TeachingAssignment").objects.create(principal=p,offering=o,role="instructor")
        with transaction.atomic():
            e = model("Enrollment").objects.create(principal=p,offering=o,status="active")
            period = model("EnrollmentPeriod").objects.create(enrollment=e,offering=o,status="active",valid_from=timezone.now(),reason="Preserve history",actor=p)
        m.role="participant"
        m.save()  # WP01 could leave a stale staff row; WP02 must close it on upgrade.
        executor = MigrationExecutor(connection)
        executor.migrate(latest)
        assert EnrollmentPeriod.objects.get(pk=period.pk).reason == "Preserve history"
        assert TeachingAssignment.objects.get(pk=grant.pk).revoked_at is not None
        ServiceMembership.objects.filter(principal_id=p.pk).update(role="educator")
        assert TeachingAssignment.objects.get(pk=grant.pk).revoked_at is not None
    finally:
        MigrationExecutor(connection).migrate(latest)
