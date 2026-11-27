from django.conf import settings
from django.urls import include, path

from foundation import views
from foundation import admin_api
from foundation.author_urls import author_patterns
from foundation.delivery_api import delivery_patterns
from foundation.attempt_api import attempt_patterns
from foundation.artifact_api import artifact_patterns
from foundation.evaluation_api import evaluation_patterns

prefix = settings.BUSINESS_PREFIX.lstrip("/")
root = settings.API_ROOT.lstrip("/")
urlpatterns = [
    path(f"{root}/health", views.health),
    path(f"{root}/health/ready", views.readiness),
    path(f"{prefix}context/", views.ContextView.as_view()),
    path(f"{prefix}offerings/", views.OfferingListView.as_view()),
    path(f"{prefix}offerings/<uuid:offering_id>/", views.OfferingDetailView.as_view()),
    path(f"{prefix}offerings/<uuid:offering_id>/sections/<uuid:section_id>/", views.SectionDetailView.as_view()),
]
urlpatterns += [
    path(f"{prefix}cohorts/", admin_api.CollectionView.as_view(), {"kind": "cohorts"}),
    path(f"{prefix}cohorts/<uuid:resource_id>/members/", admin_api.CollectionView.as_view(), {"kind": "cohort-members"}),
    path(f"{prefix}cohorts/<uuid:resource_id>/members/<uuid:child_id>/close/", admin_api.RevokeView.as_view(), {"operation": "cohort_member.close"}),
    path(f"{prefix}offerings/<uuid:offering_id>/metadata/", admin_api.MetadataView.as_view()),
    path(f"{prefix}offerings/<uuid:offering_id>/roster/", admin_api.RosterView.as_view()),
    path(f"{prefix}offerings/<uuid:offering_id>/enrollments/<uuid:resource_id>/", admin_api.EnrollmentView.as_view()),
    path(f"{prefix}offerings/<uuid:offering_id>/sections/<uuid:resource_id>/metadata/", admin_api.MetadataView.as_view()),
    path(f"{prefix}offerings/<uuid:offering_id>/staff/<uuid:resource_id>/revoke/", admin_api.RevokeView.as_view(), {"operation": "staff.revoke"}),
    path(f"{prefix}offerings/<uuid:offering_id>/groups/<uuid:resource_id>/members/", admin_api.CollectionView.as_view(), {"kind": "group-members"}),
    path(f"{prefix}offerings/<uuid:offering_id>/groups/<uuid:resource_id>/mentors/", admin_api.CollectionView.as_view(), {"kind": "mentors"}),
    path(f"{prefix}offerings/<uuid:offering_id>/groups/<uuid:resource_id>/members/<uuid:child_id>/revoke/", admin_api.RevokeView.as_view(), {"operation": "group_member.revoke"}),
    path(f"{prefix}offerings/<uuid:offering_id>/groups/<uuid:resource_id>/mentors/<uuid:child_id>/revoke/", admin_api.RevokeView.as_view(), {"operation": "mentor.revoke"}),
    path(f"{prefix}offerings/<uuid:offering_id>/learner-sets/<uuid:resource_id>/members/", admin_api.CollectionView.as_view(), {"kind": "set-members"}),
]
for segment, kind in (("sections", "sections"), ("staff", "staff"), ("groups", "groups"), ("learner-sets", "sets"), ("audit", "audit")):
    urlpatterns.append(path(f"{prefix}offerings/<uuid:offering_id>/{segment}/", admin_api.CollectionView.as_view(), {"kind": kind}))
urlpatterns += author_patterns(prefix) + delivery_patterns(prefix) + attempt_patterns(prefix) + artifact_patterns(prefix)
if settings.PROVISIONING_ENABLED:
    # Operator opt-in, internal ingress/network only. No portal registration implied.
    urlpatterns += [
        path(f"{root}/internal/holon/roles/", views.RoleCatalogView.as_view()),
        path(f"{root}/internal/holon/users/<int:auth_id>/", views.ProvisionUserView.as_view()),
    ]
if settings.HOLON_WORKER_ENABLED:
    from config import celery  # Initialize the adapter's process-wide producer.
    from foundation.deadline_operations import metrics, submissions

    urlpatterns += [
        path(f"{root}/internal/async/", include("holon_tasks.django_app.urls")),
        path(f"{root}/internal/async/metrics/", metrics),
        path(f"{root}/internal/async/submissions/", submissions),
    ]
handler404 = "foundation.errors.not_found"
handler500 = "foundation.errors.server_error"

urlpatterns += evaluation_patterns(prefix)
