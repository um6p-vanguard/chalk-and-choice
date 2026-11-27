"""Private, parent-scoped binary upload and download."""
from django.db import IntegrityError, OperationalError
from django.http import FileResponse
from django.urls import path
from rest_framework import serializers
from rest_framework.exceptions import NotFound
from rest_framework.response import Response
from rest_framework.views import APIView

from .artifact_models import DELIVERY_PURPOSES
from .artifact_policy import invalid
from .artifacts import READY, attempt_for, metadata, scoped_artifact, upload
from .artifact_storage import verified_stream, storage, InvalidObject, MissingObject, unavailable
from .author_api import StrictShape
from .errors import ServiceError


class UploadInput(StrictShape):
    task_part_id = serializers.UUIDField()
    request_id = serializers.UUIDField()
    purpose = serializers.ChoiceField(choices=DELIVERY_PURPOSES)
    source_artifact_id = serializers.UUIDField(required=False)


class ArtifactUpload(APIView):
    parser_classes = []

    def post(self, request, release_id, attempt_id):
        attempt_for(request.user, release_id, attempt_id)
        if any(len(request.query_params.getlist(key)) != 1 for key in request.query_params):
            invalid("Provide each upload field once.")
        form = UploadInput(data=request.query_params.dict())
        if not form.is_valid() or request.content_type != "application/octet-stream":
            invalid("Use a typed binary upload and the documented fields.")
        length = request.META.get("CONTENT_LENGTH", "")
        if not length.isascii() or not length.isdecimal() or len(length) > 10:
            invalid("Provide an exact Content-Length for the binary upload.")
        try:
            value = upload(request.user, release_id, attempt_id, form.validated_data,
                           request.headers.get("X-Artifact-Name", ""), request.headers.get("X-Artifact-Media-Type", ""),
                           lambda: request.stream, int(length))
        except IntegrityError:
            raise ServiceError("artifact_conflict", "The draft or artifact changed during the upload.", 409) from None
        except OperationalError:
            raise ServiceError("artifact_conflict", "The artifact reservation could not finish. Retry with the same request ID.", 409) from None
        except (OSError, MissingObject):
            raise unavailable() from None
        return Response(value)


class ArtifactDetail(APIView):
    def get(self, request, release_id, attempt_id, artifact_id, download=False):
        attempt = attempt_for(request.user, release_id, attempt_id)
        row = scoped_artifact(attempt, artifact_id)
        if not download:
            return Response(metadata(row))
        return private_download(request, row, lambda: attempt_for(request.user, release_id, attempt_id))


def private_download(request, row, recheck):
    if row.state not in READY:
        raise NotFound("Resource not found.")
    try:
        stream = verified_stream(storage(), row)
    except (MissingObject, InvalidObject):
        raise NotFound("Resource not found.") from None
    # If verification took time, recheck access before releasing any byte.
    try:
        recheck()
    except Exception:
        stream.close()
        raise
    inline = request.query_params.get("preview") == "1" and row.media_type == "image/png"
    response = FileResponse(stream, as_attachment=not inline, filename=row.display_name,
                            content_type="image/png" if inline else "application/octet-stream")
    response["Cross-Origin-Resource-Policy"] = "same-origin"
    response["X-Content-Type-Options"] = "nosniff"
    return response


def artifact_patterns(prefix):
    root = prefix + "assigned-releases/<uuid:release_id>/attempts/<uuid:attempt_id>/artifacts/"
    return [
        path(root, ArtifactUpload.as_view()),
        path(root+"<uuid:artifact_id>/", ArtifactDetail.as_view()),
        path(root+"<uuid:artifact_id>/download/", ArtifactDetail.as_view(), {"download": True}),
    ]
