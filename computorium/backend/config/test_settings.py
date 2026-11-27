"""Test configuration only. PostgreSQL URL must still be supplied explicitly."""
import os

os.environ.setdefault("DJANGO_SECRET_KEY", "test-only-not-a-production-secret-0123456789abcdef")
os.environ.setdefault("AUTH_REDIS_URL", "redis://127.0.0.1:6399/0")
os.environ.setdefault("DJANGO_DEBUG", "true")
os.environ.setdefault("DJANGO_ALLOWED_HOSTS", "testserver,localhost,127.0.0.1")
os.environ.setdefault("CSRF_TRUSTED_ORIGINS", "http://testserver,http://localhost:3109")
os.environ.setdefault("CORS_ALLOWED_ORIGINS", "http://localhost:3109")
from .settings import *  # noqa: F403
