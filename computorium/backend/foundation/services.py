from django.db import IntegrityError, connection, transaction
from django.utils import timezone

from .errors import ServiceError
from .models import AuditEvent, CourseAdministration, Enrollment, EnrollmentPeriod, Principal, ServiceMembership, GroupMembership
from .scope import effective


@transaction.atomic
def provision_member(auth_id, email, name, role, active, *, machine_actor="auth-provisioning"):
    if role not in ServiceMembership.Role.values or type(active) is not bool or type(auth_id) is not int or not 0 < auth_id <= 2**63-1:
        raise ServiceError("invalid_provisioning", "Invalid identity, role or active status.", 422)
    # Database-scoped identity serialization, including first-time provisioning.
    with connection.cursor() as cursor:
        cursor.execute("SELECT pg_advisory_xact_lock(%s)", [auth_id])
    try:
        with transaction.atomic():
            principal, created = Principal.objects.get_or_create(pk=auth_id, defaults={"normalized_email": email, "display_name": name})
            principal = Principal.objects.select_for_update().get(pk=auth_id)
            identity_changed = not created and (principal.normalized_email != email or principal.display_name != name)
            if identity_changed:
                principal.normalized_email, principal.display_name = email, name
                principal.save(update_fields=["normalized_email", "display_name", "updated_at"])
            member = ServiceMembership.objects.select_for_update().filter(principal=principal).first()
            state = "active" if active else "disabled"
            changed = member is None or member.role != role or member.status != state
            previous = {"role": member.role, "status": member.status} if member else None
            if member is None:
                member = ServiceMembership.objects.create(principal=principal, role=role, status=state, provisioned_by=machine_actor)
            elif changed:
                member.role, member.status = role, state
                member.revision += 1
                member.save(update_fields=["role", "status", "revision", "updated_at"])
            if changed or created or identity_changed:
                AuditEvent.objects.create(machine_actor=machine_actor, action="membership.provisioned", target_type="Principal", target_id=str(auth_id), changes={"previous": previous, "role": role, "status": state, "identity_changed": identity_changed})
            return principal, member, created
    except IntegrityError:
        raise ServiceError("identity_conflict", "The identity requires reconciliation.", 409) from None


@transaction.atomic
def change_enrollment(enrollment_id, *, actor, section=None, status="active", reason, at=None):
    if not reason.strip() or status not in ("active", "suspended", "withdrawn", "completed"):
        raise ServiceError("invalid_transition", "Provide a valid enrollment transition and reason.")
    now = at or timezone.now()
    enrollment = Enrollment.objects.select_for_update().select_related("offering").get(pk=enrollment_id)
    member = ServiceMembership.objects.select_for_update().filter(principal=actor, status="active", role__in=["educator", "service_admin"]).first()
    if not actor.local_active or member is None or not effective(CourseAdministration.objects.filter(principal=actor, course=enrollment.offering.course), now).exists():
        raise ServiceError("permission_denied", "Course administration permission is required.", 403)
    if section and section.offering_id != enrollment.offering_id:
        raise ServiceError("invalid_scope", "The section is outside this offering.")
    current = enrollment.periods.select_for_update().filter(valid_until__isnull=True).first()
    if current:
        if current.valid_from >= now:
            raise ServiceError("invalid_transition", "The transition time must follow the current period.")
        current.valid_until = now
        current.revision += 1
        current.save(update_fields=["valid_until", "revision", "updated_at"])
    enrollment.status = status
    enrollment.revision += 1
    enrollment.save(update_fields=["status", "revision", "updated_at"])
    period = EnrollmentPeriod.objects.create(offering=enrollment.offering, enrollment=enrollment, section=section, status=status, valid_from=now, reason=reason.strip(), actor=actor)
    from django.db.models import Q
    incompatible = GroupMembership.objects.select_for_update().filter(enrollment=enrollment, revoked_at__isnull=True).filter(Q(valid_until__isnull=True) | Q(valid_until__gt=now))
    if status == "active":
        incompatible = incompatible.filter(Q(group__section__isnull=False) & ~Q(group__section=section))
    for membership in incompatible:
        if membership.valid_until is None and membership.valid_from < now:
            membership.valid_until = now
        membership.revoked_at = now
        membership.revision += 1
        membership.save(update_fields=["valid_until", "revoked_at", "revision", "updated_at"])
    AuditEvent.objects.create(actor=actor, course=enrollment.offering.course, offering=enrollment.offering, action="enrollment.transitioned", target_type="Enrollment", target_id=str(enrollment.pk), reason=reason.strip(), changes={"period_id": str(period.pk), "status": status, "section_id": str(section.pk) if section else None})
    return period
