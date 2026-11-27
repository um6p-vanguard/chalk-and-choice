"""Producer configuration for the shared Holon Worker adapter."""
from celery import Celery

app = Celery("computorium")
app.config_from_object("django.conf:settings", namespace="CELERY")
app.set_default()
