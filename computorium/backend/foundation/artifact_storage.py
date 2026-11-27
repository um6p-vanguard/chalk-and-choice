"""Private object backends. Object identities never come from a request."""
import errno
import hashlib
import os
import re
import stat
import tempfile
import uuid
from contextlib import contextmanager
from functools import lru_cache
from itertools import islice
from pathlib import Path
from urllib.parse import urlsplit

from botocore.exceptions import BotoCoreError, ClientError
from django.conf import settings

from .errors import ServiceError

CHUNK = 64 * 1024
SPOOL_LIMIT = 512 * 1024
KEY = re.compile(r"[0-9a-f]{32}")
PREFIX = "computorium-artifacts/v1/"


class MissingObject(Exception):
    pass


class InvalidObject(Exception):
    pass


def unavailable():
    return ServiceError("artifact_storage_unavailable", "Private artifact storage is temporarily unavailable.", 503)


def check_key(key):
    if not KEY.fullmatch(key):
        raise InvalidObject


class FilesystemStorage:
    def __init__(self, root):
        self.path = Path(root)
        if (not self.path.is_absolute() or self.path.resolve() != self.path
            or self.path.is_relative_to(settings.BASE_DIR.parent.parent) or self.path == Path("/")):
            raise unavailable()
        with self.directory():
            pass

    @contextmanager
    def directory(self):
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                metadata = os.fstat(fd)
                if metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077:
                    raise unavailable()
                yield fd
            finally:
                os.close(fd)
        except OSError:
            raise unavailable() from None

    def create(self, key, stream, size):
        check_key(key)
        stage = ".stage-" + uuid.uuid4().hex
        with self.directory() as directory:
            created_stage = False
            try:
                fd = os.open(stage, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=directory)
                created_stage = True
                with os.fdopen(fd, "wb") as output:
                    stream.seek(0)
                    while chunk := stream.read(CHUNK):
                        output.write(chunk)
                    output.flush()
                    os.fsync(output.fileno())
                try:
                    os.link(stage, key, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
                except FileExistsError:
                    pass  # The caller verifies the existing object's exact identity.
                os.fsync(directory)
            finally:
                if created_stage:
                    os.unlink(stage, dir_fd=directory)

    @contextmanager
    def read(self, key):
        check_key(key)
        with self.directory() as directory:
            try:
                fd = os.open(key, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
            except FileNotFoundError:
                raise MissingObject from None
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise InvalidObject from None
                raise
            with os.fdopen(fd, "rb") as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    raise InvalidObject
                yield stream

    def keys(self, limit):
        with self.directory() as directory:
            with os.scandir(directory) as entries:
                return [entry.name for entry in islice(entries, limit)]


class S3Storage:
    def __init__(self, client, bucket):
        self.client = client
        self.bucket = bucket

    def create(self, key, stream, size):
        check_key(key)
        try:
            stream.seek(0)
            self.client.put_object(
                Bucket=self.bucket, Key=PREFIX+key, Body=stream, ContentLength=size,
                ContentType="application/octet-stream", CacheControl="no-store", IfNoneMatch="*",
            )
        except ClientError as exc:
            if exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode") != 412:
                raise unavailable() from None
        except BotoCoreError:
            raise unavailable() from None

    @contextmanager
    def read(self, key):
        check_key(key)
        try:
            response = self.client.get_object(Bucket=self.bucket, Key=PREFIX+key)
            body = response["Body"]
            try:
                yield body
            finally:
                body.close()
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") in ("NoSuchKey", "404", "NotFound"):
                raise MissingObject from None
            raise unavailable() from None
        except BotoCoreError:
            raise unavailable() from None

    def keys(self, limit):
        try:
            items = self.client.get_paginator("list_objects_v2").paginate(
                Bucket=self.bucket, Prefix=PREFIX, PaginationConfig={"MaxItems": limit, "PageSize": min(limit, 100)},
            )
            return [row["Key"][len(PREFIX):] for page in items for row in page.get("Contents", [])]
        except (ClientError, BotoCoreError):
            raise unavailable() from None


@lru_cache(maxsize=4)
def s3_backend(endpoint, bucket, region, access, secret):
    from boto3 import client
    from botocore.config import Config

    try:
        url = urlsplit(endpoint)
    except ValueError:
        raise unavailable() from None
    if (url.scheme != "https" or not url.hostname or url.username or url.password
        or url.path not in ("", "/") or url.query or url.fragment or not all((bucket, access, secret))):
        raise unavailable()
    return S3Storage(client(
        "s3", endpoint_url=endpoint, region_name=region, aws_access_key_id=access, aws_secret_access_key=secret,
        config=Config(
            connect_timeout=3, read_timeout=5, retries={"total_max_attempts": 2},
            s3={"addressing_style": "path"}, request_checksum_calculation="when_required",
        ),
    ), bucket)


def storage():
    if settings.ARTIFACT_BACKEND == "filesystem":
        return FilesystemStorage(settings.ARTIFACT_FS_ROOT)
    if settings.ARTIFACT_BACKEND == "s3":
        return s3_backend(settings.ARTIFACT_S3_ENDPOINT, settings.ARTIFACT_S3_BUCKET, settings.ARTIFACT_S3_REGION,
                          settings.ARTIFACT_S3_ACCESS_KEY, settings.ARTIFACT_S3_SECRET_KEY)
    raise unavailable()


def configured():
    try:
        storage()
        return True
    except ServiceError:
        return False


def verified_stream(backend, artifact):
    """Return a bounded copy of exactly the bytes which passed verification."""
    output = tempfile.SpooledTemporaryFile(max_size=SPOOL_LIMIT, mode="w+b")
    try:
        checksum = hashlib.sha256()
        length = 0
        with backend.read(artifact.storage_key) as source:
            while chunk := source.read(CHUNK):
                length += len(chunk)
                if length > artifact.byte_size:
                    raise InvalidObject
                checksum.update(chunk)
                output.write(chunk)
        if length != artifact.byte_size or checksum.hexdigest() != artifact.sha256:
            raise InvalidObject
        output.seek(0)
        return output
    except Exception:
        output.close()
        raise
