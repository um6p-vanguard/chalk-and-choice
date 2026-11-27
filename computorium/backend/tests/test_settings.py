import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("change", [
    {"DATABASE_URL": "sqlite:///tmp/not-allowed.db"},
    {"AUTH_REDIS_URL": "redis://task-redis:6379/0"},
    {"DJANGO_DEBUG": "yes"},
    {"DJANGO_SECRET_KEY": "short"},
    {"CORS_ALLOWED_ORIGINS": "*"},
    {"SERVICE_SLUG": "Bad/slug"},
    {"HOLON_PROVISIONING_ENABLED": "true", "HOLON_PROVISIONING_TOKEN": ""},
])
def test_invalid_configuration_fails_at_startup(change):
    env = {**os.environ, "DJANGO_SECRET_KEY": "test-only-configuration-validation-0123456789", "AUTH_REDIS_URL": "redis://127.0.0.1:6399/0", "DJANGO_DEBUG": "false", **change}
    result = subprocess.run([sys.executable, "-c", "import config.settings"], cwd=ROOT, env=env, capture_output=True, text=True)
    assert result.returncode != 0
    assert "ImproperlyConfigured" in result.stderr


def test_foundation_has_no_password_models_or_future_modules():
    from django.apps import apps
    names = {model.__name__ for model in apps.get_app_config("foundation").get_models()}
    assert names == {"Principal", "ServiceMembership", "Course", "CourseOffering", "Section", "Enrollment", "EnrollmentPeriod", "CourseAdministration", "TeachingAssignment", "AuditEvent", "StudyGroup", "GroupMembership", "MentorAssignment", "Cohort", "CohortMembership", "LearnerSet", "LearnerSetMember", "Curriculum", "CurriculumAuthorGrant", "CourseCurriculum", "QuestionVersion", "AssessmentDefinition", "AssessmentVersion", "TaskPart", "InstructionalResource", "CourseContentVersion", "ContentAssessment", "ContentResource", "LearningOutcome", "OutcomeMapping",
                     "OfferingContentBinding", "Audience", "AudienceTarget", "AssessmentRelease",
                     "ReleaseRevision", "ReleaseRecipient", "Accommodation", "AssessmentAttempt", "AttemptResponse", "Artifact", "Evaluation", "EvaluationPart", "ReviewDecision"}
    assert not any(field.name in ("password", "password_hash") for model in apps.get_models() for field in model._meta.fields)
