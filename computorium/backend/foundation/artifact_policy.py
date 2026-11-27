"""Published profiles and bounded validation of untrusted artifact bytes."""
import binascii
import csv
import hashlib
import io
import re
import struct
import tempfile
import warnings
import zlib
from dataclasses import dataclass
from pathlib import PurePosixPath
from urllib.parse import unquote

from PIL import Image

from .artifact_storage import CHUNK, SPOOL_LIMIT, configured
from .errors import ServiceError

CODE_KINDS = frozenset(("code_script", "code_function", "code_class"))
ARTIFACT_KINDS = CODE_KINDS | {"file_artifact", "plot_artifact"}
SOURCE_LIMIT = 131_072
OBJECT_LIMIT = 10 * 1024 * 1024
OFFERING_LIMIT = 128 * 1024 * 1024
OFFERING_COUNT = 256
PART_COUNT = 20
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
LANG_SUFFIX = {"python": ".py", "c": ".c", "cpp": ".cpp", "java": ".java", "javascript": ".js", "julia": ".jl", "r": ".r"}
FILE_MEDIA = {"text/plain": ".txt", "text/csv": ".csv", "image/png": ".png"}
SAFE_NAME = re.compile(r"[^A-Za-z0-9_. -]")
NUMERIC_CELL = re.compile(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?")


def invalid(message="The file does not match the published artifact profile."):
    raise ServiceError("invalid_artifact", message, 422)


def too_large():
    raise ServiceError("artifact_too_large", "The upload exceeds the allowed byte or image limit.", 413)


@dataclass(frozen=True)
class Profile:
    limit: int
    media_type: str
    name: str


def accepts(question):
    if question.kind not in ARTIFACT_KINDS or question.marking_contract.get("evaluation") != "manual":
        return False
    if question.kind in CODE_KINDS:
        return question.response_schema.get("language") in LANG_SUFFIX
    allowed = set(question.response_schema.get("allowed_types", []))
    return "image/png" in allowed if question.kind == "plot_artifact" else bool(allowed.intersection(FILE_MEDIA))


def available(question):
    return accepts(question) and configured()


def public_profile(question):
    if not accepts(question):
        return None
    schema = question.response_schema
    if question.kind in CODE_KINDS:
        return {"language": schema["language"], "source_suffix": LANG_SUFFIX[schema["language"]], "source_max_bytes": SOURCE_LIMIT}
    if question.kind == "plot_artifact":
        return {"max_bytes": schema["max_bytes"], "allowed_types": ["image/png"], "source_suffix": ".txt", "source_max_bytes": SOURCE_LIMIT}
    return {"max_bytes": schema["max_bytes"], "allowed_types": sorted(set(schema["allowed_types"]).intersection(FILE_MEDIA))}


def filename(encoded):
    if not encoded or len(encoded) > 512:
        invalid("Supply a short display filename.")
    try:
        raw = unquote(encoded, errors="strict")
    except UnicodeError:
        invalid("Supply a valid display filename.")
    if not raw or len(raw) > 140 or "/" in raw or "\\" in raw or any(ord(c)<32 or ord(c)==127 for c in raw) or raw.startswith("."):
        invalid("Use a simple filename without path components.")
    safe = SAFE_NAME.sub("_", raw).strip()
    if not safe or safe.startswith("."):
        invalid("Use a simple display filename.")
    return safe


def profile(question, purpose, encoded_name, hint):
    if not accepts(question):
        invalid("This published question has no supported artifact profile.")
    schema = question.response_schema
    name = filename(encoded_name)
    suffix = PurePosixPath(name).suffix.lower()
    if purpose == "source" and question.kind in CODE_KINDS | {"plot_artifact"}:
        expected = LANG_SUFFIX[schema["language"]] if question.kind in CODE_KINDS else ".txt"
        limit, media = SOURCE_LIMIT, "text/plain"
        if suffix != expected:
            invalid("Use the source extension defined by the question.")
    elif (purpose, question.kind) in (("file_response", "file_artifact"), ("plot", "plot_artifact")):
        media = next((kind for kind, extension in FILE_MEDIA.items() if extension == suffix), None)
        if (media is None or media not in schema["allowed_types"] or (purpose == "plot" and media != "image/png")):
            invalid("This file type is unavailable for the published question.")
        limit = min(schema["max_bytes"], OBJECT_LIMIT)
    else:
        invalid("Artifact purpose does not match the published question.")
    if hint and hint not in (media, "application/octet-stream"):
        invalid("The declared file type does not match the selected artifact profile.")
    return Profile(limit, media, name)


def clean_text(raw, purpose, media):
    if purpose != "source" and (b"%PDF-" in raw[:1024] or raw.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08", b"GIF87a", b"GIF89a"))):
        invalid("Archive, PDF and binary image bytes are unavailable as text responses.")
    try:
        text = raw.decode("utf-8")
    except UnicodeError:
        invalid("Upload valid UTF-8 text.")
    if text.startswith("\ufeff") or any(ord(c)<32 and c not in "\t\r\n" or ord(c)==127 for c in text):
        invalid("The text includes unsupported binary controls.")
    if purpose != "source" and re.search(r"<\s*(?:!|\?|/?[a-z])", text, re.I):
        invalid("HTML, SVG and markup documents are unavailable as file responses.")
    if media == "text/csv":
        try:
            for number, row in enumerate(csv.reader(io.StringIO(text), strict=True), 1):
                if number > 100_000 or len(row) > 200:
                    too_large()
                if any((value := cell.lstrip()).startswith(("=", "+", "-", "@")) and not NUMERIC_CELL.fullmatch(value) for cell in row):
                    invalid("CSV uploads must contain literal cells rather than formulas.")
        except csv.Error:
            invalid("Upload a well-formed CSV file.")


PNG_OPTIONAL = {b"PLTE", b"tRNS", b"sRGB", b"gAMA", b"cHRM", b"pHYs", b"tEXt"}


def check_png(raw):
    if not raw.startswith(PNG_SIGNATURE):
        invalid("Upload a valid PNG.")
    offset = len(PNG_SIGNATURE)
    compressed = bytearray()
    previous, expected, ancillary, chunks = None, None, 0, 0
    seen = set()
    while offset+12 <= len(raw):
        chunks += 1
        if chunks > 4096:
            too_large()
        length, kind = struct.unpack_from(">I4s", raw, offset)
        end = offset+12+length
        if end > len(raw):
            invalid("Upload a complete PNG.")
        data = raw[offset+8:end-4]
        if binascii.crc32(data, binascii.crc32(kind)) != struct.unpack_from(">I", raw, end-4)[0]:
            invalid("Upload a PNG with valid chunk checksums.")
        if previous is None:
            if kind != b"IHDR" or length != 13:
                invalid("Upload a PNG with a valid header.")
            width, height, depth, color, compression, filtering, interlace = struct.unpack(">IIBBBBB", data)
            if not 0 < width <= 2048 or not 0 < height <= 2048 or width*height > 4_194_304:
                too_large()
            channels = {0:1, 2:3, 3:1, 4:2, 6:4}.get(color)
            if not channels or depth != 8 or compression or filtering or interlace:
                invalid("Use a static, non-interlaced 8-bit PNG.")
            expected = height*(1+width*channels)
        elif kind == b"IDAT":
            if b"IDAT" in seen and previous != b"IDAT":
                invalid("PNG pixel chunks must be contiguous.")
            compressed.extend(data)
        elif kind == b"IEND":
            if length or end != len(raw) or not compressed:
                invalid("PNG trailing data and missing pixels are prohibited.")
            try:
                decoder = zlib.decompressobj()
                pixels = decoder.decompress(compressed, expected+1)
                if len(pixels) != expected or not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
                    invalid("PNG pixel data does not match the declared dimensions.")
            except zlib.error:
                invalid("Upload a valid PNG pixel stream.")
            return
        elif kind in PNG_OPTIONAL and b"IDAT" not in seen:
            ancillary += length
            if ancillary > 8192:
                too_large()
        else:
            invalid("This PNG includes unsupported chunks or animation.")
        offset, previous = end, kind
        seen.add(kind)
    invalid("Upload a complete PNG.")


def clean_png(raw, output):
    check_png(raw)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(io.BytesIO(raw), formats=["PNG"]) as image:
                if getattr(image, "n_frames", 1) != 1:
                    invalid("Upload a single-frame PNG.")
                image.load()
                rgba = image.convert("RGBA")
                rgba.info.clear()
                rgba.save(output, format="PNG", compress_level=6)
    except (OSError, ValueError, SyntaxError, Image.DecompressionBombError, Image.DecompressionBombWarning):
        invalid("Upload a decodable static PNG.")


@dataclass(frozen=True)
class Prepared:
    stream: object
    raw_sha256: str
    sha256: str
    byte_size: int


def prepare(stream, length, selected, purpose):
    """Read up to the published transport bound, then validate the private spool."""
    if length > selected.limit:
        too_large()
    if length <= 0:
        invalid("Upload a nonempty object.")
    with tempfile.SpooledTemporaryFile(max_size=SPOOL_LIMIT, mode="w+b") as incoming:
        raw_digest = hashlib.sha256()
        remaining = length
        while remaining:
            chunk = stream.read(min(remaining, CHUNK))
            if not chunk:
                invalid("The uploaded bytes do not match Content-Length.")
            if len(chunk) > remaining:
                too_large()
            incoming.write(chunk)
            raw_digest.update(chunk)
            remaining -= len(chunk)
        if stream.read(1):
            too_large()
        incoming.seek(0)
        raw = incoming.read()
        output = tempfile.SpooledTemporaryFile(max_size=SPOOL_LIMIT, mode="w+b")
        try:
            if selected.media_type == "image/png":
                clean_png(raw, output)
            else:
                clean_text(raw, purpose, selected.media_type)
                output.write(raw)
            size = output.tell()
            if size > selected.limit:
                too_large()
            output.seek(0)
            stored_digest = hashlib.sha256()
            while chunk := output.read(CHUNK):
                stored_digest.update(chunk)
            output.seek(0)
            return Prepared(output, raw_digest.hexdigest(), stored_digest.hexdigest(), size)
        except BaseException:
            output.close()
            raise
