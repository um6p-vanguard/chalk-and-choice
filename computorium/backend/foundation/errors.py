import uuid

from django.http import JsonResponse
from rest_framework.exceptions import APIException


class ServiceError(APIException):
    def __init__(self, code, message, status=400):
        self.status_code = status
        super().__init__(detail=message, code=code)


def payload(request, code, message):
    return {"error": {"code": code, "message": message}, "correlation_id": getattr(request, "correlation_id", str(uuid.uuid4()))}


def exception_handler(exc, context):
    from rest_framework.views import exception_handler as drf_exception_handler
    response = drf_exception_handler(exc, context)
    if response is None:
        return None
    code = getattr(exc, "default_code", "invalid_request")
    if isinstance(getattr(exc, "detail", None), str):
        code = getattr(exc.detail, "code", code)
        message = str(exc.detail)
    else:
        message = "The request is invalid."
    response.data = payload(context["request"], code, message)
    return response


def csrf_failure(request, reason=""):
    return JsonResponse(payload(request, "csrf_failed", "Request verification failed."), status=403)


def not_found(request, exception=None):
    return JsonResponse(payload(request, "not_found", "Resource not found."), status=404)


def server_error(request):
    return JsonResponse(payload(request, "unavailable", "The service is temporarily unavailable."), status=503)
