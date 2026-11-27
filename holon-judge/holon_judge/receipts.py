"""Ed25519 terminal receipts and owner-side verification."""
import base64
import binascii
import hmac
from dataclasses import dataclass
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .contracts import ContractError, canonical, fingerprint, time_text, uuid_text, validate, wire_time
from .policy import PROFILES

DOMAIN = b"holon.judge.result.v1\x00"
TERMINAL = ("completed", "operational_failure", "cancelled")


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def unb64(value):
    try:
        raw = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
        if b64(raw) != value:
            raise ValueError("Noncanonical base64url")
        return raw
    except (ValueError, binascii.Error, TypeError) as exc:
        raise ContractError("Invalid key or signature encoding") from exc


@dataclass(frozen=True)
class TrustedKey:
    public: Ed25519PublicKey
    status: str = "active"


def bindings(job):
    runtime = job["runtime"]
    return {
        **{key: job[key] for key in ("owner", "job_id", "correlation_id", "evaluation_part_id", "request_digest")},
        "question_digest": job["question"]["sha256"], "source_digest": job["source"]["sha256"],
        "suite_digest": job["test_suite"]["artifact"]["sha256"], "suite_version_id": job["test_suite"]["version_id"],
        "runtime_digest": runtime["image_digest"], "harness_digest": runtime["harness_digest"],
        "evaluator_version": runtime["harness_version"], "resource_profile": runtime["resource_profile"],
    }


def check_result(result, job, expected_cases):
    validate("result", result)
    uuid_text(result["receipt_id"])
    if any(result.get(key) != value for key, value in bindings(job).items()):
        raise ContractError("Receipt does not bind the accepted job")
    if wire_time(result["finished_at"]) < wire_time(result["started_at"]):
        raise ContractError("Invalid receipt timing")
    status = result["status"]
    cases = result["cases"]
    if status == "operational_failure":
        if not result["failure_code"] or cases:
            raise ContractError("Failure may not score cases")
    elif status == "cancelled":
        if result["failure_code"] is not None or cases:
            raise ContractError("Cancellation may not score cases")
    else:
        actual = [uuid_text(case["case_id"]) for case in cases]
        if (result["failure_code"] is not None or not actual or len(set(actual)) != len(actual)
                or actual != list(expected_cases)):
            raise ContractError("Case identities differ from the frozen suite")
        profile = PROFILES[job["runtime"]["resource_profile"]]
        if sum(case["metrics"]["cpu_ms"] for case in cases) > profile.suite_cpu_ms:
            raise ContractError("Suite CPU budget exceeded")
        if sum(case["metrics"]["wall_ms"] for case in cases) > profile.suite_wall_ms:
            raise ContractError("Suite wall budget exceeded")
        for case in cases:
            caps = {"cpu_ms": profile.cpu_seconds * 1000, "wall_ms": profile.wall_ms,
                    "peak_memory_bytes": profile.memory_bytes, "output_bytes": profile.output_bytes}
            if any(case["metrics"][key] > limit for key, limit in caps.items()):
                raise ContractError("Receipt exceeds the pinned case budget")


def issue(job, outcome, started, finished, key_id, secret, expected_cases):
    content = {
        "schema_version": "holon.judge.result.v1", "issuer": "holon-shared-judge", "key_id": key_id,
        "receipt_id": str(uuid4()), **bindings(job), "status": outcome["status"],
        "failure_code": outcome.get("failure_code"), "cases": outcome.get("cases", []),
        "started_at": time_text(started), "finished_at": time_text(finished),
    }
    content["result_digest"] = fingerprint(content)
    content["signature"] = b64(secret.sign(DOMAIN + canonical(content)))
    check_result(content, job, expected_cases)
    return content


def verify(result, job, expected_cases, keys):
    check_result(result, job, expected_cases)
    trusted = keys.get(result["key_id"])
    if trusted is None or trusted.status not in ("active", "retired"):
        raise ContractError("Untrusted receipt key")
    if not hmac.compare_digest(result["result_digest"], fingerprint(result, "result_digest", "signature")):
        raise ContractError("Receipt digest mismatch")
    signature = unb64(result["signature"])
    payload = canonical({key: value for key, value in result.items() if key != "signature"})
    try:
        trusted.public.verify(signature, DOMAIN + payload)
    except (ValueError, InvalidSignature) as exc:
        raise ContractError("Invalid receipt signature") from exc
    return result


def signer(encoded):
    try:
        return Ed25519PrivateKey.from_private_bytes(unb64(encoded.strip()))
    except ValueError as exc:
        raise ContractError("Invalid signing key") from exc
