import uuid
from urllib.parse import urlsplit

from django.conf import settings
from django.http import JsonResponse

from .errors import payload


class CorrelationMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        try:
            correlation = str(uuid.UUID(request.headers.get("X-Correlation-ID", "")))
        except (ValueError, TypeError, AttributeError):
            correlation = str(uuid.uuid4())
        request.correlation_id = correlation
        response = self.get_response(request)
        response["X-Correlation-ID"] = correlation
        response["Cache-Control"] = "no-store"
        response["X-Content-Type-Options"] = "nosniff"
        response["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
        return response


class TrustedWriteOriginMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.path.startswith(settings.BUSINESS_PREFIX) and request.method not in ("GET", "HEAD", "OPTIONS"):
            origin = request.headers.get("Origin")
            if origin is None:
                referer = urlsplit(request.headers.get("Referer", ""))
                origin = f"{referer.scheme}://{referer.netloc}" if referer.scheme and referer.netloc else ""
            if origin not in settings.CSRF_TRUSTED_ORIGINS:
                return JsonResponse(payload(request, "untrusted_origin", "Request origin is not permitted."), status=403)
        return self.get_response(request)
