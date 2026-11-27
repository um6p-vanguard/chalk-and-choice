import json
import uuid
from dataclasses import dataclass
from functools import lru_cache
from urllib.parse import urlsplit

import redis
from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.validators import validate_email
from django.db import IntegrityError, transaction
from rest_framework.authentication import BaseAuthentication, SessionAuthentication
from rest_framework.exceptions import AuthenticationFailed
from rest_framework.permissions import BasePermission, SAFE_METHODS

from .errors import ServiceError
from .models import AuditEvent, Principal, ServiceMembership


@lru_cache(maxsize=1)
def session_store():
    return redis.Redis.from_url(settings.AUTH_REDIS_URL, socket_connect_timeout=1, socket_timeout=1, max_connections=16, decode_responses=False)


def read_session(session_id):
    try:
        return session_store().get(f"session:{session_id}")
    except redis.RedisError:
        raise ServiceError("auth_unavailable", "Authentication is temporarily unavailable.", 503) from None


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate identity field")
        result[key] = value
    return result


@dataclass(frozen=True)
class CentralIdentity:
    id: int
    email: str
    name: str
    username: str

    @classmethod
    def parse(cls, raw):
        try:
            if not isinstance(raw, (str, bytes)) or len(raw) > 65536:
                raise ValueError
            data = json.loads(raw, object_pairs_hook=unique_object)
            if not isinstance(data, dict) or type(data.get("id")) is not int or not 0 < data["id"] <= 2**63 - 1:
                raise ValueError
            if data.get("role") not in ("User", "SuperUser") or data.get("is_active") is not True:
                raise ValueError
            for field, limit in (("email", 254), ("name", 255), ("username", 150)):
                if type(data.get(field)) is not str or not data[field].strip() or len(data[field]) > limit:
                    raise ValueError
            email = data["email"].strip().lower()
            validate_email(email)
            return cls(data["id"], email, data["name"].strip(), data["username"].strip())
        except (ValueError, TypeError, ValidationError, UnicodeError, RecursionError):
            raise AuthenticationFailed("Invalid or expired Holon session.") from None


@dataclass(frozen=True)
class MembershipContext:
    role: str


class HolonSessionAuthentication(BaseAuthentication):
    def authenticate(self, request):
        cookie = request.COOKIES.get("session_id")
        try:
            if not cookie or len(cookie) != 36:
                raise ValueError
            key = str(uuid.UUID(cookie))
        except (ValueError, TypeError, AttributeError):
            raise AuthenticationFailed("Authentication is required.") from None
        identity = CentralIdentity.parse(read_session(key))
        if request.method not in SAFE_METHODS:
            # Header-based CSRF on the raw request avoids parsing a binary upload
            # before the view has scoped the assignment and enforced its byte cap.
            csrf_request = request._request if request.content_type == "application/octet-stream" else request
            SessionAuthentication().enforce_csrf(csrf_request)
        try:
            with transaction.atomic():
                principal = Principal.objects.select_for_update().filter(pk=identity.id, local_active=True).first()
                if principal is None:
                    raise ServiceError("service_access_required", "Your account has no active service access.", 403)
                membership = ServiceMembership.objects.filter(principal=principal, status="active").first()
                if membership is None:
                    raise ServiceError("service_access_required", "Your account has no active service access.", 403)
                changed = []
                for field, value in (("normalized_email", identity.email), ("display_name", identity.name)):
                    if getattr(principal, field) != value:
                        setattr(principal, field, value)
                        changed.append(field)
                if changed:
                    principal.save(update_fields=[*changed, "updated_at"])
                    AuditEvent.objects.create(actor=principal, action="identity.reconciled", target_type="Principal", target_id=str(principal.pk), changes={"fields": changed})
        except IntegrityError:
            raise ServiceError("identity_conflict", "Your identity needs administrator reconciliation.", 409) from None
        return principal, MembershipContext(membership.role)

    def authenticate_header(self, request):
        return "HolonSession"


class ActiveMembership(BasePermission):
    def has_permission(self, request, view):
        return bool(request.user and isinstance(request.auth, MembershipContext))
