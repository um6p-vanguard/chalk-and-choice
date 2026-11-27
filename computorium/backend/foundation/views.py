import secrets
import uuid

from django.conf import settings
from django.db import connection
from django.http import JsonResponse
from django.middleware.csrf import get_token
from rest_framework import serializers
from rest_framework.exceptions import NotFound
from rest_framework.pagination import PageNumberPagination
from rest_framework.response import Response
from rest_framework.views import APIView

from .errors import ServiceError
from .models import ServiceMembership
from .scope import AcademicScope
from .services import provision_member


def health(request):
    return JsonResponse({"status": "ok", "service": settings.SERVICE_SLUG})


def readiness(request):
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
    except Exception:
        return JsonResponse({"status": "unavailable"}, status=503)
    return JsonResponse({"status": "ready"})


class ScopedPagination(PageNumberPagination):
    page_size = 25
    page_size_query_param = "page_size"
    max_page_size = 100


class ContextView(APIView):
    def get(self, request):
        return Response({
            "principal": {"id": request.user.pk, "name": request.user.display_name},
            "membership": {"role": request.auth.role},
            "service": settings.SERVICE_SLUG,
            "csrf_token": get_token(request),
        })


def section_data(section):
    return {"id": str(section.pk), "code": section.code, "title": section.title, "status": section.status}


def offering_data(offering, scope):
    sections = list(scope.sections(offering.pk).order_by("code"))
    return {
        "id": str(offering.pk),
        "revision": offering.revision,
        "course": {"id": str(offering.course_id), "code": offering.course.code, "title": offering.course.title},
        "academic_year": offering.academic_year, "term": offering.term,
        "delivery_key": offering.delivery_key, "status": offering.status,
        "timezone": offering.timezone, "starts_at": offering.starts_at, "ends_at": offering.ends_at,
        "sections": [section_data(section) for section in sections],
        "visible_section_count": len(sections),
        "access": {"enrolled": scope.periods.filter(offering_id=offering.pk).exists(), "teaching": scope.teaching.filter(offering_id=offering.pk).exists(), "course_administration": scope.administration.filter(course_id=offering.course_id).exists()},
    }


class OfferingListView(APIView):
    def get(self, request):
        scope = AcademicScope(request.user, request.auth.role)
        query = scope.offerings()  # Scope before filters, count or pagination.
        search = request.query_params.get("q", "").strip()
        if len(search) > 128:
            raise ServiceError("invalid_search", "Search must contain at most 128 characters.")
        if search:
            from django.db.models import Q
            query = query.filter(Q(course__code__icontains=search) | Q(course__title__icontains=search))
        for key in ("section", "course"):
            value = request.query_params.get(key)
            if value:
                try:
                    identifier = uuid.UUID(value)
                except (ValueError, TypeError, AttributeError):
                    raise ServiceError("invalid_filter", "Use a valid filter identifier.") from None
                if key == "section":
                    query = query.filter(pk__in=scope.all_sections().filter(pk=identifier).values("offering_id"))
                else:
                    query = query.filter(course_id=identifier)
        paginator = ScopedPagination()
        page = paginator.paginate_queryset(query.order_by("course__code", "academic_year", "term", "id"), request)
        return paginator.get_paginated_response([offering_data(obj, scope) for obj in page])


class OfferingDetailView(APIView):
    def get(self, request, offering_id):
        scope = AcademicScope(request.user, request.auth.role)
        offering = scope.offerings().filter(pk=offering_id).first()
        if offering is None:
            raise NotFound("Resource not found.")
        return Response(offering_data(offering, scope))


class SectionDetailView(APIView):
    def get(self, request, offering_id, section_id):
        scope = AcademicScope(request.user, request.auth.role)
        section = scope.sections(offering_id).filter(pk=section_id).first()
        if section is None:
            raise NotFound("Resource not found.")
        return Response(section_data(section))


class StrictBoolean(serializers.BooleanField):
    def to_internal_value(self, data):
        if type(data) is not bool:
            self.fail("invalid", input=data)
        return data


class ProvisioningInput(serializers.Serializer):
    email = serializers.EmailField(max_length=254)
    username = serializers.CharField(max_length=150)
    first_name = serializers.CharField(max_length=50, allow_blank=True)
    last_name = serializers.CharField(max_length=50, allow_blank=True)
    role = serializers.ChoiceField(choices=ServiceMembership.Role.values)
    is_active = StrictBoolean()

    def to_internal_value(self, data):
        if any(type(data.get(field)) is not str for field in ("email", "username", "first_name", "last_name")):
            raise serializers.ValidationError("Identity fields must be strings.")
        return super().to_internal_value(data)

    def validate(self, attrs):
        if not (attrs["first_name"] + attrs["last_name"]).strip():
            raise serializers.ValidationError("A display name is required.")
        return attrs


class ProvisioningBoundary(APIView):
    authentication_classes = []
    permission_classes = []

    def initial(self, request, *args, **kwargs):
        supplied = request.headers.get("Authorization", "")
        expected = f"Bearer {settings.HOLON_PROVISIONING_TOKEN}"
        if (not settings.PROVISIONING_ENABLED or not settings.HOLON_PROVISIONING_TOKEN
                or not secrets.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8"))):
            raise ServiceError("machine_auth_required", "Service authentication is required.", 403)
        if request.query_params.getlist("service") != [settings.SERVICE_SLUG]:
            raise NotFound("Resource not found.")
        super().initial(request, *args, **kwargs)


class RoleCatalogView(ProvisioningBoundary):
    def get(self, request):
        descriptions = {
            "participant": ["Read own assigned courses and enrollment context"],
            "educator": ["Read explicitly assigned academic scopes; no automatic course grants"],
            "service_admin": ["Operate service; academic access requires independent course grants"],
        }
        return Response({"roles": [{"id": key, "name": label, "permissions": descriptions[key]} for key, label in ServiceMembership.Role.choices]})


class ProvisionUserView(ProvisioningBoundary):
    def put(self, request, auth_id):
        if not isinstance(request.data, dict) or set(request.data) != set(ProvisioningInput().fields):
            raise ServiceError("invalid_provisioning", "Provide the documented identity and single-role fields.", 422)
        serializer = ProvisioningInput(data=request.data)
        if not serializer.is_valid():
            raise ServiceError("invalid_provisioning", "Invalid identity, role or active status.", 422)
        item = serializer.validated_data
        principal, member, created = provision_member(auth_id, item["email"].strip().lower(), f'{item["first_name"]} {item["last_name"]}'.strip(), item["role"], item["is_active"])
        return Response({"user_id": principal.pk, "role": member.role, "is_active": member.status == "active", "created": created})
