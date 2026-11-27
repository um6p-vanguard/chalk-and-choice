import json
import uuid
from unittest.mock import patch

import pytest
from django.core.management import call_command
from rest_framework.test import APIClient


def uid(key):
    return uuid.uuid5(uuid.NAMESPACE_URL, "https://computorium.invalid/wp01/" + key)


def identity(auth_id=1001, **changes):
    names = {1001: "learner", 1002: "educator", 1003: "unassigned", 1004: "other-learner", 1005: "course-admin"}
    name = names.get(auth_id, "unknown")
    return {"id": auth_id, "email": name + "@computorium.example", "username": name, "name": name.replace("-", " ").title(), "role": "User", "is_active": True, **changes}


@pytest.fixture
def academics(transactional_db):
    call_command("loaddata", "academic_demo", verbosity=0)


@pytest.fixture
def api(academics):
    client = APIClient(enforce_csrf_checks=True)
    client.cookies["session_id"] = str(uuid.uuid4())
    with patch("foundation.authentication.read_session", return_value=json.dumps(identity())) as read:
        yield client, read
