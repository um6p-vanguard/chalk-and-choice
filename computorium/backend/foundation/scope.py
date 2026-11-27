from django.db.models import Q
from django.utils import timezone

from .models import CourseAdministration, CourseOffering, EnrollmentPeriod, Section, TeachingAssignment, MentorAssignment


def effective(queryset, now):
    return queryset.filter(valid_from__lte=now, revoked_at__isnull=True).filter(Q(valid_until__isnull=True) | Q(valid_until__gt=now))


class AcademicScope:
    """One request's scope; never derived from a central role or request owner ID."""
    def __init__(self, principal, role):
        self.principal = principal
        self.now = timezone.now()
        self.periods = EnrollmentPeriod.objects.filter(enrollment__principal=principal, enrollment__status="active", status="active", valid_from__lte=self.now).filter(Q(valid_until__isnull=True) | Q(valid_until__gt=self.now))
        staff = role in ("educator", "service_admin")
        self.teaching = effective(TeachingAssignment.objects.filter(principal=principal), self.now) if staff else TeachingAssignment.objects.none()
        self.administration = effective(CourseAdministration.objects.filter(principal=principal), self.now) if staff else CourseAdministration.objects.none()
        self.mentoring = effective(MentorAssignment.objects.filter(principal=principal, group__status="active"), self.now) if staff else MentorAssignment.objects.none()

    def offerings(self):
        return CourseOffering.objects.filter(
            Q(pk__in=self.periods.values("offering_id"))
            | Q(pk__in=self.teaching.values("offering_id"))
            | Q(course_id__in=self.administration.values("course_id"))
            | Q(pk__in=self.mentoring.values("offering_id"))
        ).select_related("course")

    def all_sections(self):
        return Section.objects.filter(offering_id__in=self.offerings().values("id")).filter(
            Q(offering__course_id__in=self.administration.values("course_id"))
            | Q(offering_id__in=self.teaching.filter(section__isnull=True).values("offering_id"))
            | Q(pk__in=self.periods.values("section_id"))
            | Q(pk__in=self.teaching.values("section_id"))
            | Q(pk__in=self.mentoring.values("group__section_id"))
        )

    def sections(self, offering_id):
        return self.all_sections().filter(offering_id=offering_id)
