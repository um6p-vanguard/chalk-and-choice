"""Test-only Gunicorn entry point for a hard process loss after owner commit."""
import os
import signal
from urllib.parse import urlsplit

url = urlsplit(os.environ.get("DATABASE_URL", ""))
if (os.environ.get("WP08_CRASH_HARNESS") != "true"
        or os.environ.get("ALLOW_SYNTHETIC_DATA") != "true"
        or url.hostname != "127.0.0.1" or not url.path.startswith("/computorium_wp08_")):
    raise SystemExit("Use a disposable loopback WP08 owner database.")
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.test_settings")

from django.core.wsgi import get_wsgi_application

owner = get_wsgi_application()


def application(environ, start_response):
    response = owner(environ, start_response)
    if (environ.get("PATH_INFO") == "/computorium-api/internal/async/execute/"
            and environ.get("HTTP_X_WP08_CRASH") == "after-owner-commit"
            and environ.get("HTTP_AUTHORIZATION") == "Bearer " + os.environ["HOLON_WORKER_TOKEN"]
            and response.status_code == 200):
        # Django has returned from the adapter transaction. Gunicorn has yet to
        # consume the WSGI iterable and send the response body.
        os.kill(os.getpid(), signal.SIGKILL)
    return response
