"""Version 1 learner response validation and canonicalization."""
import math
import re
from decimal import Decimal

from .content_contracts import canonical, digest
from .errors import ServiceError

SUPPORTED = frozenset(("numeric", "mcq", "multi_select", "short_answer", "structured"))
MAX_BODY_BYTES = 524_288
DECIMAL = re.compile(r"-?(?:0|[1-9][0-9]{0,6})(?:\.[0-9]{1,12})?")
INTEGER = re.compile(r"-?(?:0|[1-9][0-9]{0,18})")


def invalid(message="The response does not match the published question format."):
    raise ServiceError("invalid_response", message, 422)


def check_wire(value, depth=0):
    if depth > 10:
        invalid("Response JSON exceeds its nesting limit.")
    if type(value) is str:
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            invalid("Response text must be valid UTF-8.")
        if "\x00" in value:
            invalid("Response text cannot include a null character.")
    elif type(value) is float and not math.isfinite(value):
        invalid("Use finite response values.")
    elif type(value) is dict:
        for key, item in value.items():
            check_wire(key, depth+1)
            check_wire(item, depth+1)
    elif type(value) is list:
        for item in value:
            check_wire(item, depth+1)


def decimal_value(value):
    if type(value) is not str or not DECIMAL.fullmatch(value):
        invalid("Enter a finite decimal string with at most twelve fractional digits.")
    number = Decimal(value)
    if abs(number) > 1_000_000:
        invalid("The decimal is outside the supported range.")
    return "0" if not number else format(number.normalize(), "f")


def integer_value(value):
    # Text permits full int64 precision in JavaScript. Numeric inputs must be exactly representable there.
    if type(value) is int and abs(value) <= 2**53-1:
        value = str(value)
    if type(value) is not str or not INTEGER.fullmatch(value):
        invalid("Use exact integers, or quoted decimal integers for large int64 values.")
    number = int(value)
    if not -(2**63) <= number < 2**63:
        invalid("An integer is outside the signed 64-bit range.")
    return str(number)


def float_value(value):
    if type(value) not in (int, float):
        invalid()
    try:
        number = float(value)
    except OverflowError:
        invalid("Use a finite 64-bit number.")
    if not math.isfinite(number):
        invalid("Use a finite 64-bit number.")
    return number if number else 0.0


def boolean_value(value):
    if type(value) is not bool:
        invalid()
    return value


def record_field(kind, value):
    if kind == "integer":
        return integer_value(value)
    if kind == "decimal":
        return decimal_value(value)
    if kind == "boolean":
        return boolean_value(value)
    if kind == "string" and type(value) is str:
        return value
    if kind == "array" and type(value) is list:
        return value
    if kind == "record" and type(value) is dict:
        return value
    invalid()


def structured_value(schema, value):
    if schema["dtype"] == "record":
        fields = schema["fields"]
        if type(value) is not dict or value.keys() != fields.keys():
            invalid("Use the exact published record fields.")
        normalized = {key: record_field(kind, value[key]) for key, kind in fields.items()}
    else:
        normalize = {"bool": boolean_value, "float64": float_value, "int64": integer_value}[schema["dtype"]]
        shape = schema["shape"]
        if math.prod(shape) > schema["max_elements"]:
            invalid("The structured response exceeds its element limit.")

        def visit(item, dimension):
            if dimension == len(shape):
                return normalize(item)
            if type(item) is not list or len(item) != shape[dimension]:
                invalid("Use the exact published array dimensions.")
            return [visit(child, dimension+1) for child in item]

        normalized = visit(value, 0)
    if max(len(canonical(item).encode("utf-8")) for item in (value, normalized)) > schema["max_bytes"]:
        invalid("The structured response exceeds its published byte limit.")
    return normalized


def answer_value(question, value):
    check_wire(value)
    kind, schema = question.kind, question.response_schema
    if kind == "short_answer":
        if type(value) is not str or len(value) > schema["max_length"]:
            invalid("Use text within the published length limit.")
        return value
    if kind == "numeric":
        return decimal_value(value)
    if kind in ("mcq", "multi_select"):
        choices = {choice["id"] for choice in question.public_content["choices"]}
        if (type(value) is not list or not schema["min_choices"] <= len(value) <= schema["max_choices"]
            or any(type(key) is not str or key not in choices for key in value)
            or len(set(value)) != len(value)):
            invalid("Select unique published choices within the displayed bounds.")
        return sorted(value)
    if kind == "structured":
        return structured_value(schema, value)
    invalid("This question type is unavailable for submission.")


def response_manifest(attempt, rows):
    from .artifact_policy import ARTIFACT_KINDS
    from .artifacts import SLOTS, descriptor

    entries = []
    version = 1
    for row in sorted(rows, key=lambda item: str(item.task_part_id)):
        value = row.value
        if row.kind in ARTIFACT_KINDS:
            version = 2
            value = {slot + "_id": descriptor(obj) for slot in SLOTS if (obj := getattr(row, slot)) is not None}
        entries.append({"task_part_id": str(row.task_part_id), "kind": row.kind, "value": value})
    return {
        "schema_version": version,
        "attempt_id": str(attempt.pk),
        "assessment_version_id": str(attempt.assessment_version_id),
        "content_version_id": str(attempt.content_version_id),
        "answers": entries,
    }


def response_digest(attempt, rows):
    return digest(response_manifest(attempt, rows))
