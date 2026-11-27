"""Assertions for a disposable HTTP/Worker run. See WP08_REPORT.md for orchestration."""
import http.client
import json
import os
import sys
import time
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen
from uuid import uuid4

SWEEP = "holon.computorium.sweep_expired_attempts.v1"


def main():
    owner = urlsplit(os.environ["WP08_SMOKE_OWNER"])
    db = urlsplit(os.environ["DATABASE_URL"])
    if (os.environ.get("ALLOW_SYNTHETIC_DATA") != "true"
            or owner.scheme != "http" or owner.hostname != "127.0.0.1"
            or db.hostname != "127.0.0.1" or not db.path.startswith("/computorium_wp08_")):
        raise SystemExit("Use a disposable WP08 owner on loopback.")
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.test_settings")
    import django
    django.setup()
    from holon_tasks.django_app.models import JobExecution, TaskOutbox
    from foundation.models import AssessmentAttempt, AuditEvent

    token = os.environ["HOLON_WORKER_TOKEN"]
    base = owner.geturl().rstrip("/")
    route = "/computorium-api/internal/async/"

    def request(path, payload=None, bearer=token):
        headers = {"Authorization": f"Bearer {bearer}", "Content-Type": "application/json"}
        wire = json.dumps(payload).encode() if payload is not None else None
        try:
            with urlopen(Request(base + path, data=wire, headers=headers), timeout=15) as response:
                return response.status, json.load(response)
        except HTTPError as exc:
            return exc.code, json.load(exc)

    def await_result(check, seconds=75):
        stop = time.monotonic() + seconds
        while time.monotonic() < stop:
            result = check()
            if result:
                return result
            time.sleep(.4)
        raise AssertionError("Timed out waiting for a durable receipt")

    def message(task=SWEEP, args=(), job_id=None):
        return {"job_id": job_id or str(uuid4()), "task_name": task, "args": list(args), "schema_version": 1}

    phase, attempt_id = sys.argv[1:]
    attempt = AssessmentAttempt.objects.get(pk=attempt_id)
    if phase == "outage":
        assert request("/computorium-api/health/ready")[0] == 200
        status, sweep = request(route + "execute/", message())
        assert status == 200 and sweep["result"] == {"reserved": 1}
        job = TaskOutbox.objects.get(args__1=attempt_id)
        assert job.published_at is None
        assert request(route + "outbox/publish/", {}) == (200, {"published": 0})
        job.refresh_from_db()
        assert job.attempts == 1 and not job.published_at
        assert request("/computorium-api/health/ready")[0] == 200
        assert request(route + "execute/", message(), "unrelated-owner")[0] == 403
        print("Outage: committed reservation, deferred publication, healthy owner.")
    elif phase in ("recovery", "scheduled"):
        audit = await_result(lambda: AuditEvent.objects.filter(
            target_id=attempt_id, action="attempt.deadline_finalize",
        ).first())
        attempt.refresh_from_db()
        job = TaskOutbox.objects.get(pk=audit.request_id)
        receipt = JobExecution.objects.get(pk=job.task_id)
        assert job.published_at and receipt.status == "completed"
        assert attempt.state == "submitted" and not attempt.submitted_at
        assert receipt.result == {"status": "deadline_finalized"}
        assert request(route + "execute/", message(job.task_name, job.args, job.task_id))[1]["cached"]
        assert request(route + "execute/", message(job.task_name, [str(uuid4()), *job.args[1:]], job.task_id))[0] == 409
        assert AuditEvent.objects.filter(action="attempt.deadline_finalize", target_id=attempt_id).count() == 1
        queue_delay = (receipt.created_at - job.published_at).total_seconds()
        lateness = (attempt.deadline_finalized_at - attempt.deadline_at).total_seconds()
        print(f"{phase}: actual dispatch and one receipt. Queue delay {queue_delay:.2f}s, deadline lateness {lateness:.2f}s.")
    elif phase in ("lost-reply", "owner-crash"):
        assert attempt.state == "draft"
        assert request(route + "execute/", message())[1]["result"] == {"reserved": 1}
        job = TaskOutbox.objects.get(args__1=attempt_id)
        wire = message(job.task_name, job.args, job.task_id)
        connection = http.client.HTTPConnection(owner.hostname, owner.port, timeout=5)
        headers = {"Content-Type": "application/json", "Authorization": f"Bearer {token}"}
        if phase == "owner-crash":
            headers["X-WP08-Crash"] = "after-owner-commit"
        connection.request("POST", route + "execute/", body=json.dumps(wire), headers=headers)
        if phase == "owner-crash":
            try:
                connection.getresponse()
            except (http.client.RemoteDisconnected, ConnectionResetError):
                pass
            else:
                raise AssertionError("The owner sent a response before crashing")
        connection.close()
        await_result(lambda: JobExecution.objects.filter(pk=job.task_id, status="completed").exists(), 15)
        assert request(route + "execute/", wire)[1]["cached"]
        assert AuditEvent.objects.filter(target_id=attempt_id, action="attempt.deadline_finalize").count() == 1
        print(f"{phase}: committed owner receipt replayed exactly once.")
    else:
        raise SystemExit("Select outage, recovery, scheduled, lost-reply, or owner-crash.")


if __name__ == "__main__":
    main()
