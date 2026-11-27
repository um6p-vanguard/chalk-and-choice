"""Smoke assertions for a real shared Worker, one Beat and disposable task Redis."""
import json
import os
import sys
import time
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen
from uuid import uuid4


def main():
    owner = urlsplit(os.environ.get("WP09_SMOKE_OWNER", ""))
    db = urlsplit(os.environ.get("DATABASE_URL", ""))
    if (os.environ.get("ALLOW_SYNTHETIC_DATA") != "true" or owner.scheme != "http"
            or owner.hostname != "127.0.0.1" or db.hostname != "127.0.0.1"
            or not db.path.startswith("/computorium_wp09_")):
        raise SystemExit("Use a disposable WP09 database and loopback owner.")
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.test_settings")
    import django
    django.setup()
    from holon_tasks.django_app.models import JobExecution, TaskOutbox
    from foundation.evaluations import JOB
    from foundation.models import AuditEvent, Evaluation

    def post(path, payload):
        request = Request(
            owner.geturl().rstrip("/") + "/computorium-api/internal/async/" + path,
            data=json.dumps(payload).encode(), headers={
                "Authorization": "Bearer " + os.environ["HOLON_WORKER_TOKEN"],
                "Content-Type": "application/json",
            },
        )
        try:
            with urlopen(request, timeout=15) as response:
                return response.status, json.load(response)
        except HTTPError as exc:
            return exc.code, json.load(exc)

    phase, attempt = sys.argv[1:]
    if phase == "outage":
        status, response = post("execute/", {
            "job_id": str(uuid4()), "task_name": "holon.computorium.sweep_expired_attempts.v1",
        })
        assert status == 200 and response["result"]["evaluation_reserved"] == 1
        evaluation = Evaluation.objects.get(attempt_id=attempt)
        assert evaluation.state == "queued" and not evaluation.parts.exists()
        job = TaskOutbox.objects.get(task_name=JOB, args__1=attempt)
        assert post("outbox/publish/", {}) == (200, {"published": 0})
        job.refresh_from_db()
        assert job.attempts == 1 and not job.published_at
        print("Broker outage: queued evaluation and unpublished intent committed together.")
        return
    if phase != "processed":
        raise SystemExit("Select outage or processed.")

    stop = time.monotonic() + 75
    while time.monotonic() < stop:
        evaluation = Evaluation.objects.filter(attempt_id=attempt, state="needs_review").first()
        if evaluation:
            break
        time.sleep(.4)
    else:
        raise AssertionError("Shared Worker did not complete the evaluation.")

    audit = AuditEvent.objects.get(action="evaluation.processed", target_id=str(evaluation.pk))
    job = TaskOutbox.objects.get(pk=audit.request_id, task_name=JOB)
    receipt = JobExecution.objects.get(pk=job.task_id)
    assert job.published_at and receipt.status == "completed"
    assert evaluation.parts.count() == 3
    wire = {"job_id": job.task_id, "task_name": JOB, "args": job.args, "schema_version": 1}
    assert post("execute/", wire)[1]["cached"]
    assert post("execute/", {**wire, "args": [*job.args[:3], "0" * 64, *job.args[4:]]})[0] == 409
    latency = (evaluation.finished_at - job.published_at).total_seconds()
    print(f"Shared Worker: one evaluation, three parts, cached replay and fingerprint conflict. Published to completed in {latency:.2f}s.")


if __name__ == "__main__":
    main()
