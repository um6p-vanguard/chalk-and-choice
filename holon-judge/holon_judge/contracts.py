"""Strict wire validation and canonical bytes shared by owners and Judge."""
import hashlib
import json
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from uuid import UUID

from jsonschema import Draft202012Validator


class ContractError(ValueError):
    pass


def unique_fields(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ContractError("Duplicate field")
        result[name] = value
    return result


def invalid_number(value):
    raise ContractError("Unsupported numeric literal")


def decode(raw, *, limit=16384, parse_float=invalid_number):
    if len(raw) > limit:
        raise ContractError("Payload exceeds bound")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields,
                           parse_float=parse_float, parse_constant=invalid_number)
        stack = [(value, 0)]
        count = 0
        while stack:
            item, depth = stack.pop()
            count += 1
            if count > 10000 or depth > 10:
                raise ContractError("Payload is too complex")
            if isinstance(item, dict):
                stack.extend((v, depth + 1) for v in item.values())
            elif isinstance(item, list):
                stack.extend((v, depth + 1) for v in item)
            elif isinstance(item, str):
                item.encode("utf-8")
        return value
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise ContractError("Invalid bounded JSON") from exc


def canonical(value):
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                          allow_nan=False).encode("utf-8")
    except (ValueError, UnicodeError, TypeError, RecursionError) as exc:
        raise ContractError("Value has no canonical wire encoding") from exc


def digest(data):
    return hashlib.sha256(data).hexdigest()


def fingerprint(payload, *excluded):
    return digest(canonical({key: value for key, value in payload.items() if key not in excluded}))


@lru_cache(maxsize=5)
def schema(name):
    path = Path(__file__).resolve().parent.parent / "schemas" / f"{name}.schema.json"
    return Draft202012Validator(json.loads(path.read_bytes()))


def validate(name, value):
    if not schema(name).is_valid(value):
        raise ContractError(f"Invalid {name} schema")
    return value


def uuid_text(value):
    try:
        parsed = UUID(value)
        if parsed.int and value == str(parsed):
            return value
    except (TypeError, ValueError, AttributeError):
        pass
    raise ContractError("Expected canonical UUID")


def job(raw):
    value = validate("job", decode(raw))
    for key in ("job_id", "correlation_id", "evaluation_part_id"):
        uuid_text(value[key])
    for entry, key in ((value["question"], "version_id"), (value["source"], "artifact_id"),
                       (value["test_suite"], "version_id"), (value["test_suite"]["artifact"], "artifact_id")):
        uuid_text(entry[key])
    if value["request_digest"] != fingerprint(value, "request_digest"):
        raise ContractError("Request digest mismatch")
    return value


def time_text(value):
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def wire_time(value):
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError) as exc:
        raise ContractError("Invalid UTC timestamp") from exc
