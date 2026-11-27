"""Explicit test-only HTTP harness. No runtime module imports this file.

Real Django + PostgreSQL requests; only the central session lookup is synthetic.
Run on an already seeded disposable database. No Redis reads/writes occur.
"""
import json
import os
import uuid
from urllib.parse import urlsplit
from unittest.mock import patch
from wsgiref.simple_server import WSGIRequestHandler, make_server

if os.environ.get("WP02_BROWSER_HARNESS") != "true":
    raise SystemExit("Explicit disposable browser harness opt-in required.")
url = urlsplit(os.environ.get("DATABASE_URL", ""))
if url.hostname not in ("127.0.0.1", "localhost") or not url.path.startswith("/computorium_"):
    raise SystemExit("Only a disposable loopback Computorium database is permitted.")
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.test_settings")
os.environ["DJANGO_DEBUG"] = "false"
os.environ["CSRF_TRUSTED_ORIGINS"] = "http://127.0.0.1:3109"
# Test transport is HTTP; production CSRF cookies remain Secure.
import django
django.setup()
from django.conf import settings
settings.CSRF_COOKIE_SECURE = False
from django.core.wsgi import get_wsgi_application

from tests.conftest import identity

identities = {str(uuid.uuid5(uuid.NAMESPACE_URL, f"computorium-wp02-browser:{pk}")): identity(pk) for pk in (1001,1002,1003,1005,1007)}
identities[str(uuid.uuid5(uuid.NAMESPACE_URL,"computorium-wp02-browser:1007"))].update(email="wp02-1007@computorium.example",name="Group mentor")

class Quiet(WSGIRequestHandler):
    def log_message(self, format, *args):
        pass  # Never log cookies, identities or request bodies.

with patch("foundation.authentication.read_session", side_effect=lambda key: json.dumps(identities[key]) if key in identities else None):
    with make_server("127.0.0.1",8010,get_wsgi_application(),handler_class=Quiet) as server:
        print("WP02 disposable browser API harness ready",flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
