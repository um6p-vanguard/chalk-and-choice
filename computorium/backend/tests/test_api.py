import json
import uuid
from datetime import timedelta
from unittest.mock import patch

import pytest
import redis
from django.utils import timezone
from rest_framework.test import APIClient

from foundation.authentication import read_session as real_read_session
from foundation.models import AuditEvent, CourseAdministration, Enrollment, Principal, ServiceMembership, TeachingAssignment
from foundation.services import change_enrollment, provision_member
from .conftest import identity, uid

API = "/computorium-api/api/v1/"


@pytest.mark.parametrize("credential", [None, "invalid", "a"*36, "{"+str(uuid.uuid4())+"}"])
def test_missing_malformed_cookie_rejected_without_redis(api, credential):
    client, read = api
    client.cookies.clear()
    if credential:
        client.cookies["session_id"] = credential
    response = client.get(API+"context/", HTTP_AUTHORIZATION="Bearer not-a-browser-session")
    assert response.status_code == 401
    assert response["Content-Type"].startswith("application/json")
    read.assert_not_called()


@pytest.mark.parametrize("raw", [None, "{}", "[]", "broken", b"\xff", json.dumps(identity(id=True)), json.dumps(identity(id="1001")), json.dumps(identity(id=-1)), json.dumps(identity(is_active=False)), json.dumps(identity(is_active="true")), json.dumps(identity(email="invalid")), json.dumps(identity(name=[])), json.dumps(identity(role="Observer"))])
def test_expired_invalid_inactive_identity(api, raw):
    client, read = api
    read.return_value = raw
    response = client.get(API+"context/")
    assert response.status_code == 401
    assert "session_id" not in response.content.decode()


def test_redis_outage_fails_closed(api):
    client, _ = api
    with patch("foundation.authentication.session_store") as store, patch("foundation.authentication.read_session", side_effect=real_read_session):
        store.return_value.get.side_effect = redis.ConnectionError("private connection details")
        response = client.get(API+"context/")
    assert response.status_code == 503
    assert "private" not in response.content.decode()


def test_actual_redis_reader_get_only_and_failure():
    from foundation.authentication import read_session
    from foundation.errors import ServiceError
    with patch("foundation.authentication.session_store") as pool:
        pool.return_value.get.return_value = b'{}'
        assert read_session("synthetic-uuid") == b'{}'
        assert [c[0] for c in pool.return_value.method_calls] == ["get"]
        pool.return_value.get.assert_called_once_with("session:synthetic-uuid")
        pool.return_value.get.side_effect = redis.TimeoutError("hidden infrastructure")
        with pytest.raises(ServiceError) as exc:
            read_session("synthetic-uuid")
        assert exc.value.status_code == 503


def test_valid_session_without_local_membership_is_forbidden(api):
    client, read = api
    read.return_value = json.dumps(identity(9999))
    assert client.get(API+"context/").status_code == 403
    read.return_value = json.dumps(identity())
    ServiceMembership.objects.filter(principal_id=1001).update(status="disabled")
    assert client.get(API+"context/").status_code == 403


def test_learner_independent_course_offerings(api):
    client, _ = api
    response = client.get(API+"offerings/")
    assert response.status_code == 200
    body = response.json()
    assert body["count"] == 3
    assert {row["id"] for row in body["results"]} == {str(uid("offering:"+key)) for key in ("comp101:fall2026", "comp201:fall2026", "comp101:spring2027")}
    comp101 = next(row for row in body["results"] if row["id"] == str(uid("offering:comp101:fall2026")))
    assert [row["code"] for row in comp101["sections"]] == ["A"]
    assert comp101["visible_section_count"] == 1


def test_educator_section_scope_before_search_filter_count_and_page(api):
    client, read = api
    read.return_value = json.dumps(identity(1002))
    assert client.get(API+"offerings/").json()["count"] == 2  # teaches COMP101; enrolled in COMP201
    a = client.get(API+f'offerings/{uid("offering:comp101:fall2026")}/').json()
    assert [row["code"] for row in a["sections"]] == ["A"]
    assert client.get(API+"offerings/", {"q": "COMP101", "section": str(uid("section:comp101:fall2026:B")), "page_size": 1}).json()["count"] == 0
    assert client.get(API+"offerings/", {"q": "COMP101", "page_size": 1}).json()["count"] == 1
    foreign = client.get(API+f'offerings/{uid("offering:comp101:spring2027")}/')
    assert foreign.status_code == 404


def test_nested_and_foreign_ids_do_not_reveal_sections(api):
    client, _ = api
    for offering, section in [("comp101:fall2026", "comp101:fall2026:B"), ("comp201:fall2026", "comp101:fall2026:A")]:
        response = client.get(API+f'offerings/{uid("offering:"+offering)}/sections/{uid("section:"+section)}/')
        assert response.status_code == 404
    absent = client.get(API+f'offerings/{uuid.uuid4()}/sections/{uuid.uuid4()}/')
    assert absent.json()["error"] == response.json()["error"]


def test_central_superuser_without_grants_has_no_inherited_scope(api):
    client, read = api
    read.return_value = json.dumps(identity(1003, role="SuperUser"))
    assert client.get(API+"context/").status_code == 200
    assert client.get(API+"offerings/").json()["count"] == 0
    assert client.get(API+f'offerings/{uid("offering:comp101:fall2026")}/').status_code == 404
    assert client.get("/computorium-api/admin/").status_code == 404


def test_revocation_and_role_downgrade_take_effect_next_request(api):
    client, read = api
    read.return_value = json.dumps(identity(1002))
    assert client.get(API+"offerings/").json()["count"] == 2
    provision_member(1002, "educator@computorium.example", "Educator", "participant", True)
    assert client.get(API+"offerings/").json()["count"] == 1
    assert TeachingAssignment.objects.filter(principal_id=1002).count() == 1
    ServiceMembership.objects.filter(principal_id=1002).update(status="disabled")
    assert client.get(API+"offerings/").status_code == 403


def test_revoked_enrollment_and_expired_teaching_are_excluded(api):
    client, read = api
    change_enrollment(uid("enrollment:1001:comp101:fall2026"), actor=Principal.objects.get(pk=1005), status="withdrawn", reason="Synthetic revocation")
    assert client.get(API+"offerings/").json()["count"] == 2
    read.return_value = json.dumps(identity(1002))
    TeachingAssignment.objects.filter(principal_id=1002).update(revoked_at=timezone.now())
    assert client.get(API+"offerings/").json()["count"] == 1


def test_safe_error_and_correlation_id_and_no_root_duplicates(api):
    client, _ = api
    response = client.get(API+"offerings/", {"course": "bad", "role": "service_admin"}, HTTP_X_CORRELATION_ID="not-a-safe-id")
    assert response.status_code == 400
    assert response.json()["correlation_id"] == response["X-Correlation-ID"]
    uuid.UUID(response["X-Correlation-ID"])
    for path in ("/offerings/", "/context/", "/login/", "/computorium-api/internal/holon/roles/?service=computorium"):
        assert client.get(path).status_code == 404


def test_csrf_and_exact_origins_on_browser_writes(api):
    client, _ = api
    assert client.post(API+"context/", {}, HTTP_ORIGIN="https://evil.invalid").status_code == 403
    assert client.post(API+"context/", {}).status_code == 403
    assert client.post(API+"context/", {}, HTTP_ORIGIN="http://testserver").status_code == 403
    token = client.get(API+"context/").json()["csrf_token"]
    valid = client.post(API+"context/", {}, HTTP_ORIGIN="http://testserver", HTTP_X_CSRFTOKEN=token)
    assert valid.status_code == 405  # Auth + CSRF passed; foundation is intentionally read-only.
    assert valid["Content-Type"].startswith("application/json")


def test_credentialed_cors_is_exact(api):
    client, _ = api
    allowed = client.options(API+"context/", HTTP_ORIGIN="http://localhost:3109", HTTP_ACCESS_CONTROL_REQUEST_METHOD="GET")
    assert allowed["Access-Control-Allow-Origin"] == "http://localhost:3109"
    assert allowed["Access-Control-Allow-Credentials"] == "true"
    denied = client.options(API+"context/", HTTP_ORIGIN="http://evil.invalid", HTTP_ACCESS_CONTROL_REQUEST_METHOD="GET")
    assert "Access-Control-Allow-Origin" not in denied


def test_scoped_pagination_and_foreign_filter_counts(api):
    client, _ = api
    first = client.get(API+"offerings/", {"page_size": 1})
    assert first.json()["count"] == 3 and len(first.json()["results"]) == 1
    assert "/computorium-api/api/v1/offerings/" in first.json()["next"]
    second = client.get(API+"offerings/", {"page_size": 1, "page": 2})
    assert first.json()["results"][0]["id"] != second.json()["results"][0]["id"]
    foreign = client.get(API+"offerings/", {"section": str(uid("section:comp101:fall2026:B"))})
    absent = client.get(API+"offerings/", {"section": str(uuid.uuid4())})
    assert foreign.json() == absent.json() == {"count": 0, "next": None, "previous": None, "results": []}


def test_expired_staff_grant_never_produces_access(api):
    client, read = api
    read.return_value = json.dumps(identity(1002))
    TeachingAssignment.objects.filter(principal_id=1002).update(valid_until=timezone.now()-timedelta(hours=1))
    assert client.get(API+"offerings/").json()["count"] == 1


def test_identity_email_changes_are_reconciled_without_rebinding(api):
    client, read = api
    read.return_value = json.dumps(identity(email="NEW-LEARNER@computorium.example"))
    assert client.get(API+"context/").status_code == 200
    assert Principal.objects.get(pk=1001).normalized_email == "new-learner@computorium.example"
    read.return_value = json.dumps(identity(email="educator@computorium.example"))
    assert client.get(API+"context/").status_code == 409
    assert Principal.objects.get(pk=1001).normalized_email == "new-learner@computorium.example"
