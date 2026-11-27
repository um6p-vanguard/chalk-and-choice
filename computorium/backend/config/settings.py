import json
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

import dj_database_url
from corsheaders.defaults import default_headers
from django.core.exceptions import ImproperlyConfigured

BASE_DIR = Path(__file__).resolve().parent.parent
SERVICE_CONFIG = json.loads((BASE_DIR.parent / "service.config.json").read_text())
SERVICE_SLUG = os.environ.get("SERVICE_SLUG", SERVICE_CONFIG["slug"])
if not re.fullmatch(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*", SERVICE_SLUG):
    raise ImproperlyConfigured("Invalid service slug.")
PRODUCT_NAME = SERVICE_CONFIG["displayName"]
API_ROOT = f"/{SERVICE_SLUG}-api"
BUSINESS_PREFIX = f"{API_ROOT}/api/v1/"


def boolean(name, default=False):
    value = os.environ.get(name, str(default)).lower()
    if value not in ("true", "false"):
        raise ImproperlyConfigured(f"{name} must be true or false.")
    return value == "true"


def origins(name):
    result = [s.strip() for s in os.environ.get(name, "").split(",") if s.strip()]
    for value in result:
        parsed = urlsplit(value)
        if (parsed.scheme not in ("http", "https") or not parsed.hostname
                or parsed.path or parsed.query or parsed.fragment
                or parsed.username or parsed.password or "*" in value):
            raise ImproperlyConfigured(f"{name} must contain exact HTTP origins.")
    return result


SECRET_KEY = os.environ.get("DJANGO_SECRET_KEY", "")
if len(SECRET_KEY) < 32:
    raise ImproperlyConfigured("DJANGO_SECRET_KEY must contain at least 32 characters.")
DEBUG = boolean("DJANGO_DEBUG")
ALLOWED_HOSTS = [s.strip() for s in os.environ.get("DJANGO_ALLOWED_HOSTS", "localhost,127.0.0.1").split(",") if s.strip()]
if "*" in ALLOWED_HOSTS:
    raise ImproperlyConfigured("Wildcard allowed hosts are prohibited.")
database_url = os.environ.get("DATABASE_URL", "")
if urlsplit(database_url).scheme not in ("postgres", "postgresql"):
    raise ImproperlyConfigured("DATABASE_URL must explicitly select PostgreSQL.")
DATABASES = {"default": dj_database_url.parse(database_url, conn_max_age=60)}
DATABASES["default"]["OPTIONS"] = {"connect_timeout": 3, "options": "-c statement_timeout=10000 -c lock_timeout=3000"}

AUTH_REDIS_URL = os.environ.get("AUTH_REDIS_URL", "")
auth_address = urlsplit(AUTH_REDIS_URL)
if auth_address.scheme not in ("redis", "rediss") or not auth_address.hostname or auth_address.hostname == "task-redis":
    raise ImproperlyConfigured("Configure a dedicated authentication Redis URL.")
PROVISIONING_ENABLED = boolean("HOLON_PROVISIONING_ENABLED")
HOLON_PROVISIONING_TOKEN = os.environ.get("HOLON_PROVISIONING_TOKEN", "")
if PROVISIONING_ENABLED and len(HOLON_PROVISIONING_TOKEN) < 32:
    raise ImproperlyConfigured("Enabled provisioning requires a strong dedicated token.")
ALLOW_SYNTHETIC_DATA = boolean("ALLOW_SYNTHETIC_DATA")

INSTALLED_APPS = ["django.contrib.contenttypes", "django.contrib.postgres", "rest_framework", "corsheaders", "foundation"]
# Deliberately no Django auth, sessions, password backend or admin application.
MIDDLEWARE = [
    "foundation.middleware.CorrelationMiddleware",
    "corsheaders.middleware.CorsMiddleware",
    "django.middleware.security.SecurityMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "foundation.middleware.TrustedWriteOriginMiddleware",
]
ROOT_URLCONF = "config.urls"
WSGI_APPLICATION = "config.wsgi.application"
ASGI_APPLICATION = "config.asgi.application"
APPEND_SLASH = False
TIME_ZONE = "UTC"
USE_TZ = True
LANGUAGE_CODE = "en-us"
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
DATA_UPLOAD_MAX_MEMORY_SIZE = 65536
FILE_UPLOAD_MAX_MEMORY_SIZE = 0
CORS_ALLOWED_ORIGINS = origins("CORS_ALLOWED_ORIGINS")
CORS_ALLOW_CREDENTIALS = True
CORS_URLS_REGEX = rf"^{re.escape(API_ROOT)}/api/v1/"
CSRF_TRUSTED_ORIGINS = origins("CSRF_TRUSTED_ORIGINS")
CSRF_COOKIE_NAME = f"{SERVICE_SLUG.replace('-', '_')}_csrf"
CSRF_COOKIE_PATH = f"{API_ROOT}/"
CSRF_COOKIE_SECURE = not DEBUG
CSRF_COOKIE_SAMESITE = "Lax"
CSRF_FAILURE_VIEW = "foundation.errors.csrf_failure"
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "same-origin"
SESSION_COOKIE_NAME = f"{SERVICE_SLUG.replace('-', '_')}_admin_session"
SESSION_COOKIE_PATH = f"{API_ROOT}/admin/"  # Reserved only; admin is not enabled.
STATIC_URL = f"{API_ROOT}/static/"
REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": ["foundation.authentication.HolonSessionAuthentication"],
    "DEFAULT_PERMISSION_CLASSES": ["foundation.authentication.ActiveMembership"],
    "UNAUTHENTICATED_USER": None,
    "DEFAULT_RENDERER_CLASSES": ["rest_framework.renderers.JSONRenderer"],
    "EXCEPTION_HANDLER": "foundation.errors.exception_handler",
    "DEFAULT_PAGINATION_CLASS": "foundation.views.ScopedPagination",
    "PAGE_SIZE": 25,
}
LOGGING = {"version": 1, "disable_existing_loggers": False, "handlers": {"console": {"class": "logging.StreamHandler"}}, "root": {"handlers": ["console"], "level": "INFO"}}

# Explicit opt-in. The private artifact backend is independent of the Auth and Worker identities.
ARTIFACT_BACKEND = os.environ.get("COMPUTORIUM_ARTIFACT_BACKEND", "disabled")
if ARTIFACT_BACKEND not in ("disabled", "filesystem", "s3"):
    raise ImproperlyConfigured("Select a supported private artifact backend.")
ARTIFACT_FS_ROOT = os.environ.get("COMPUTORIUM_ARTIFACT_FS_ROOT", "")
ARTIFACT_S3_ENDPOINT = os.environ.get("COMPUTORIUM_ARTIFACT_S3_ENDPOINT", "")
ARTIFACT_S3_BUCKET = os.environ.get("COMPUTORIUM_ARTIFACT_S3_BUCKET", "")
ARTIFACT_S3_REGION = os.environ.get("COMPUTORIUM_ARTIFACT_S3_REGION", "us-east-1")
ARTIFACT_S3_ACCESS_KEY = os.environ.get("COMPUTORIUM_ARTIFACT_S3_ACCESS_KEY", "")
ARTIFACT_S3_SECRET_KEY = os.environ.get("COMPUTORIUM_ARTIFACT_S3_SECRET_KEY", "")
CORS_ALLOW_HEADERS = (*default_headers, "x-artifact-name", "x-artifact-media-type")

HOLON_WORKER_ENABLED = boolean("HOLON_WORKER_ENABLED")
COMPUTORIUM_EVALUATION_WORKER_ENABLED = boolean("COMPUTORIUM_EVALUATION_WORKER_ENABLED")
if COMPUTORIUM_EVALUATION_WORKER_ENABLED and not HOLON_WORKER_ENABLED:
    raise ImproperlyConfigured("Enable the shared owner adapter before enabling asynchronous evaluation.")
COMPUTORIUM_OPERATIONS_TOKEN = os.environ.get("COMPUTORIUM_OPERATIONS_TOKEN", "")
if HOLON_WORKER_ENABLED:
    from holon_tasks.django_app.settings import configure
    from holon_tasks.registry import BY_NAME

    for operation in ("finalize_attempt", "sweep_expired_attempts"):
        name = f"holon.computorium.{operation}.v1"
        if name not in BY_NAME or BY_NAME[name].service != "computorium" or not BY_NAME[name].atomic:
            raise ImproperlyConfigured("Install the reviewed Computorium Holon task registry.")
    if getattr(BY_NAME["holon.computorium.finalize_attempt.v1"], "prepare", None) != "foundation.worker_tasks.prepare_deadline_job":
        raise ImproperlyConfigured("Install the adapter with pre-lock deadline verification.")
    if COMPUTORIUM_EVALUATION_WORKER_ENABLED:
        evaluator = BY_NAME.get("holon.computorium.evaluate_submission.v1")
        if not evaluator or evaluator.service != "computorium" or not evaluator.atomic or evaluator.queue != "computorium":
            raise ImproperlyConfigured("Install the reviewed WP09 Holon task registry.")
    configure(globals(), "computorium")
    INSTALLED_APPS += ["django_celery_beat"]
    tokens = (HOLON_WORKER_TOKEN, COMPUTORIUM_OPERATIONS_TOKEN, HOLON_PROVISIONING_TOKEN)
    if len(HOLON_WORKER_TOKEN) < 32 or (COMPUTORIUM_OPERATIONS_TOKEN and len(COMPUTORIUM_OPERATIONS_TOKEN) < 32):
        raise ImproperlyConfigured("Worker and operational routes require dedicated strong tokens.")
    if any(not token.isascii() or any(char.isspace() for char in token) for token in tokens):
        raise ImproperlyConfigured("Use dedicated ASCII bearer tokens without whitespace.")
    if len(set(filter(None, tokens))) != sum(bool(token) for token in tokens):
        raise ImproperlyConfigured("Provisioning, worker, and operational tokens must be distinct.")

    def redis_address(value):
        address = urlsplit(value)
        if address.scheme not in ("redis", "rediss") or not address.hostname:
            raise ImproperlyConfigured("Configure the task Redis broker and results store.")
        return address.hostname, address.port or 6379

    if redis_address(AUTH_REDIS_URL) in {
        redis_address(CELERY_BROKER_URL), redis_address(CELERY_RESULT_BACKEND),
    }:
        raise ImproperlyConfigured("Task Redis must be independent of Auth Redis.")
    from foundation.deadline_schedule import beat_schedule
    CELERY_BEAT_SCHEDULE = beat_schedule()
    CELERY_TASK_ALWAYS_EAGER = False
