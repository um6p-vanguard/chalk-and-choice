from datetime import timedelta
from io import StringIO

import pytest
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import IntegrityError, connection, transaction
from django.db.models.deletion import ProtectedError
from django.utils import timezone

from foundation.models import AuditEvent, Course, CourseAdministration, CourseOffering, Enrollment, EnrollmentPeriod, Principal, Section, ServiceMembership, TeachingAssignment
from foundation.services import change_enrollment, provision_member
from .conftest import uid


def rejected(operation):
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            operation()
            with connection.cursor() as cursor:
                cursor.execute("SET CONSTRAINTS ALL IMMEDIATE")


def test_real_postgres_and_migrations_are_current(transactional_db):
    assert connection.vendor == "postgresql"
    with connection.cursor() as cursor:
        cursor.execute("SELECT extname FROM pg_extension WHERE extname='btree_gist'")
        assert cursor.fetchone() == ("btree_gist",)
        cursor.execute("SELECT conname FROM pg_constraint WHERE conname IN ('period_section_same_offering','period_enrollment_same_offering','teaching_section_same_offering','enrollment_period_no_overlap')")
        assert len(cursor.fetchall()) == 4
    out = StringIO()
    call_command("migrate", interactive=False, stdout=out)
    assert "No migrations to apply" in out.getvalue()
    call_command("makemigrations", check=True, dry_run=True, verbosity=0)


def test_duplicate_enrollment_rejected(academics):
    rejected(lambda: Enrollment.objects.create(principal_id=1001, offering_id=uid("offering:comp101:fall2026")))


def test_one_membership_not_one_per_role(academics):
    rejected(lambda: ServiceMembership.objects.create(principal_id=1001, role="educator", status="active", provisioned_by="test"))
    for role in ("educator", "participant"):
        provision_member(1001, "learner@computorium.example", "Learner", role, True)
    assert ServiceMembership.objects.filter(principal_id=1001).count() == 1
    assert ServiceMembership.objects.get(principal_id=1001).role == "participant"


def test_composite_period_section_scope(academics):
    enrollment = Enrollment.objects.create(principal_id=1003, offering_id=uid("offering:comp101:fall2026"))
    rejected(lambda: EnrollmentPeriod.objects.create(enrollment=enrollment, offering_id=enrollment.offering_id, section_id=uid("section:comp201:fall2026:N"), status="active", valid_from=timezone.now(), reason="wrong scope", actor_id=1005))


def test_composite_enrollment_parent_scope(academics):
    rejected(lambda: EnrollmentPeriod.objects.create(enrollment_id=uid("enrollment:1001:comp101:fall2026"), offering_id=uid("offering:comp201:fall2026"), section_id=uid("section:comp201:fall2026:N"), status="active", valid_from=timezone.now(), reason="swapped parent", actor_id=1005))


def test_composite_teaching_scope(academics):
    rejected(lambda: TeachingAssignment.objects.create(principal_id=1003, offering_id=uid("offering:comp101:fall2026"), section_id=uid("section:comp201:fall2026:N"), role="instructor"))


def test_period_overlap_and_invalid_intervals_rejected(academics):
    old = EnrollmentPeriod.objects.get(enrollment_id=uid("enrollment:1001:comp101:fall2026"))
    rejected(lambda: EnrollmentPeriod.objects.create(enrollment_id=old.enrollment_id, offering_id=old.offering_id, section_id=old.section_id, status="active", valid_from=old.valid_from + timedelta(hours=1), valid_until=old.valid_from + timedelta(hours=2), reason="overlap", actor_id=1005))
    rejected(lambda: EnrollmentPeriod.objects.create(enrollment_id=old.enrollment_id, offering_id=old.offering_id, status="active", valid_from=old.valid_from, valid_until=old.valid_from, reason="empty", actor_id=1005))


def test_enrollment_status_cannot_drift_from_history(academics):
    rejected(lambda: Enrollment.objects.filter(pk=uid("enrollment:1001:comp101:fall2026")).update(status="withdrawn"))
    rejected(lambda: Enrollment.objects.create(principal_id=1003, offering_id=uid("offering:comp101:fall2026"), status="active"))


def test_legal_section_transfer_retains_history(academics):
    key = uid("enrollment:1001:comp101:fall2026")
    old = EnrollmentPeriod.objects.get(enrollment_id=key)
    at = timezone.now()
    new = change_enrollment(key, actor=Principal.objects.get(pk=1005), section=Section.objects.get(pk=uid("section:comp101:fall2026:B")), reason="Approved section transfer", at=at)
    old.refresh_from_db()
    assert old.valid_until == new.valid_from == at
    assert old.section_id == uid("section:comp101:fall2026:A")
    assert new.section_id == uid("section:comp101:fall2026:B")
    assert EnrollmentPeriod.objects.filter(enrollment_id=key).count() == 2
    assert AuditEvent.objects.filter(action="enrollment.transitioned").count() == 1
    rejected(lambda: EnrollmentPeriod.objects.filter(pk=old.pk).update(reason="rewrite"))
    rejected(lambda: EnrollmentPeriod.objects.filter(pk=new.pk).delete())


def test_identity_and_scope_immutable_even_bulk_updates(academics):
    rejected(lambda: Principal.objects.filter(pk=1003).update(auth_user_id=9003))
    rejected(lambda: Enrollment.objects.filter(pk=uid("enrollment:1001:comp101:fall2026")).update(principal_id=1003))
    rejected(lambda: Section.objects.filter(pk=uid("section:comp101:fall2026:A")).update(offering_id=uid("offering:comp201:fall2026")))


def test_audit_is_append_only_and_context_consistent(academics):
    row = AuditEvent.objects.first()
    rejected(lambda: AuditEvent.objects.filter(pk=row.pk).update(reason="changed"))
    rejected(lambda: AuditEvent.objects.filter(pk=row.pk).delete())
    rejected(lambda: AuditEvent.objects.create(operator="test", action="invalid-context", target_type="Course", target_id="synthetic", course_id=uid("course:COMP201"), offering_id=uid("offering:comp101:fall2026")))


def test_history_protects_parent_deletion(academics):
    with pytest.raises(ProtectedError):
        Course.objects.get(code="COMP101").delete()


@pytest.mark.parametrize("model", [ServiceMembership, TeachingAssignment, CourseAdministration])
def test_grant_rows_cannot_be_deleted_even_with_direct_sql(academics, model):
    row = model.objects.first()
    def delete():
        with connection.cursor() as cursor:
            cursor.execute(f'DELETE FROM "{model._meta.db_table}" WHERE id=%s', [row.pk])
    rejected(delete)


@pytest.mark.parametrize("model", [TeachingAssignment, CourseAdministration])
def test_revoked_or_closed_grant_cannot_be_reopened(academics, model):
    row = model.objects.first()
    now = timezone.now()
    model.objects.filter(pk=row.pk).update(revoked_at=now, valid_until=now)
    rejected(lambda: model.objects.filter(pk=row.pk).update(revoked_at=None))
    rejected(lambda: model.objects.filter(pk=row.pk).update(valid_until=None))
    rejected(lambda: model.objects.filter(pk=row.pk).update(valid_from=row.valid_from - timedelta(days=1)))


def test_database_checks_roles_status_timezone_and_temporal_grants(academics):
    rejected(lambda: ServiceMembership.objects.filter(principal_id=1001).update(role="superuser"))
    rejected(lambda: CourseOffering.objects.filter(pk=uid("offering:comp101:fall2026")).update(timezone="Not/A_Zone"))
    rejected(lambda: CourseAdministration.objects.create(course_id=uid("course:COMP101"), principal_id=1005))
    rejected(lambda: TeachingAssignment.objects.create(principal_id=1002, offering_id=uid("offering:comp101:fall2026"), section_id=uid("section:comp101:fall2026:A"), role="instructor"))


def test_explicit_bootstrap_requires_membership_operator_and_reason(academics):
    args = dict(auth_user_id=1003, course_code="COMP301", course_title="Synthetic new course", operator="test-operator", reason="Approved synthetic first owner", confirm_service="computorium", stdout=StringIO())
    call_command("bootstrap_course_admin", **args)
    call_command("bootstrap_course_admin", **args)
    assert CourseAdministration.objects.filter(course__code="COMP301", principal_id=1003).count() == 1
    assert AuditEvent.objects.filter(action="course_admin.bootstrapped").count() == 1
    with pytest.raises(CommandError):
        call_command("bootstrap_course_admin", **{**args, "reason": ""})
    with pytest.raises(CommandError):
        call_command("bootstrap_course_admin", **{**args, "auth_user_id": 1001, "course_code": "COMP302"})
