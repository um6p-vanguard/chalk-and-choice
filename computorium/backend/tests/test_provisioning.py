import uuid

import pytest
from django.test import override_settings
from rest_framework.test import APIClient

from foundation.models import AuditEvent, Principal, ServiceMembership

TOKEN = "test-only-distinct-provisioning-token-0123456789"
ROOT = "/computorium-api/internal/holon/"
INPUT = {"email": "new-person@computorium.example", "username": "new-person", "first_name": "New", "last_name": "Person", "role": "educator", "is_active": True}


@pytest.fixture
def owner(academics):
    with override_settings(PROVISIONING_ENABLED=True, HOLON_PROVISIONING_TOKEN=TOKEN, ROOT_URLCONF="tests.provisioning_urls"):
        client = APIClient(enforce_csrf_checks=True)
        client.credentials(HTTP_AUTHORIZATION="Bearer "+TOKEN)
        yield client


def test_owner_catalog_matches_effective_role_enum(owner):
    response = owner.get(ROOT+"roles/?service=computorium")
    assert response.status_code == 200
    assert {row["id"] for row in response.json()["roles"]} == set(ServiceMembership.Role.values)
    assert owner.get(ROOT+"roles/?service=foreign").status_code == 404


@pytest.mark.parametrize("authorization", ["", "Bearer wrong", "Bearer test-worker-token", "Bearer test-judge-token"])
def test_internal_boundary_rejects_browser_or_other_machine_credentials(owner, authorization):
    owner.cookies["session_id"] = str(uuid.uuid4())
    owner.credentials(HTTP_AUTHORIZATION=authorization)
    response = owner.get(ROOT+"roles/?service=computorium")
    assert response.status_code == 403
    assert TOKEN not in response.content.decode()


def test_idempotent_identity_link_and_single_role_update(owner):
    url = ROOT+"users/4001/?service=computorium"
    first = owner.put(url, INPUT, format="json")
    assert first.status_code == 200 and first.json()["created"] is True
    audits = AuditEvent.objects.count()
    second = owner.put(url, INPUT, format="json")
    assert second.status_code == 200 and second.json()["created"] is False
    assert AuditEvent.objects.count() == audits
    changed = owner.put(url, {**INPUT, "role": "participant", "is_active": False}, format="json")
    assert changed.status_code == 200
    assert changed.json()["role"] == "participant" and changed.json()["is_active"] is False
    assert ServiceMembership.objects.filter(principal_id=4001).count() == 1
    assert ServiceMembership.objects.get(principal_id=4001).status == "disabled"


@pytest.mark.parametrize("changes", [{"role": "superuser"}, {"role": ["educator", "service_admin"]}, {"roles": ["educator"]}, {"is_active": "true"}, {"is_active": 1}, {"email": "bad"}, {"password": "do-not-accept"}, {"username": 42}, {"first_name": True}])
def test_bad_provisioning_rejected_before_writes(owner, changes):
    count = Principal.objects.count()
    response = owner.put(ROOT+"users/4002/?service=computorium", {**INPUT, **changes}, format="json")
    assert response.status_code == 422
    assert Principal.objects.count() == count
    assert not ServiceMembership.objects.filter(principal_id=4002).exists()


def test_email_collision_never_rebinds_a_person(owner):
    response = owner.put(ROOT+"users/4003/?service=computorium", {**INPUT, "email": "LEARNER@computorium.example"}, format="json")
    assert response.status_code == 409
    assert not Principal.objects.filter(pk=4003).exists()
    assert Principal.objects.get(pk=1001).normalized_email == "learner@computorium.example"


def test_disabled_boundary_even_with_correct_token(owner):
    with override_settings(PROVISIONING_ENABLED=False):
        assert owner.get(ROOT+"roles/?service=computorium").status_code == 403


@pytest.mark.parametrize("identifier", [0, 9223372036854775808])
def test_provisioning_id_must_be_positive_bigint_before_any_write(owner, identifier):
    count = Principal.objects.count()
    assert owner.put(ROOT+f"users/{identifier}/?service=computorium", INPUT, format="json").status_code == 422
    assert Principal.objects.count() == count


def test_duplicate_service_selector_cannot_ambiguously_bind(owner):
    assert owner.put(ROOT+"users/4999/?service=foreign&service=computorium", INPUT, format="json").status_code == 404
    assert not Principal.objects.filter(pk=4999).exists()
