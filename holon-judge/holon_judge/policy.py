"""Server-side workload identities, trusted runtime pins and hard admission budgets."""
import hashlib
import hmac
import os
import re
from dataclasses import dataclass
from pathlib import Path

from .contracts import ContractError, decode

TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
HEX = re.compile(r"[0-9a-f]{64}")
SLUG = re.compile(r"[a-z][a-z0-9-]{0,31}")


@dataclass(frozen=True)
class Profile:
    cpu_seconds: int
    wall_ms: int
    memory_bytes: int
    output_bytes: int
    suite_cpu_ms: int
    suite_wall_ms: int


MIB = 1024 * 1024
PROFILES = {
    "python-standard": Profile(1, 3500, 64 * MIB, 16384, 2500, 14000),
    "python-extended": Profile(2, 5500, 96 * MIB, 32768, 4000, 22000),
}


@dataclass(frozen=True)
class Owner:
    name: str
    submit_hash: str
    read_hash: str
    profiles: frozenset[str]
    pending: int
    retained: int
    pending_bytes: int
    pending_cpu_ms: int


@dataclass(frozen=True)
class Policy:
    enabled: bool
    image_digest: str
    harness_digest: str
    owners: dict[str, Owner]
    global_pending: int
    global_retained: int

    @classmethod
    def load(cls, path):
        raw = Path(path).read_bytes()
        value = decode(raw, limit=32768)
        try:
            owners = {}
            credentials = set()
            for name, row in value["owners"].items():
                submit, read = row["submit_sha256"], row["read_sha256"]
                if (not SLUG.fullmatch(name) or not HEX.fullmatch(submit) or not HEX.fullmatch(read)
                        or submit == read or credentials.intersection((submit, read))):
                    raise ValueError("Invalid or shared machine credential")
                credentials.update((submit, read))
                profiles = frozenset(row["profiles"])
                if not profiles or profiles - PROFILES.keys():
                    raise ValueError("Unknown profile")
                owners[name] = Owner(name, submit, read, profiles,
                                     number(row, "pending", 128), number(row, "retained", 10000),
                                     number(row, "pending_bytes", 128 * MIB), number(row, "pending_cpu_ms", 600000))
            image, harness, mode = value["image_digest"], value["harness_digest"], value["mode"]
            if (mode not in ("disabled", "local") or not re.fullmatch(r"sha256:[0-9a-f]{64}", image)
                    or not HEX.fullmatch(harness) or not 1 <= len(owners) <= 32):
                raise ValueError("Missing trusted pins or mode")
            return cls(mode == "local", image, harness, owners,
                       number(value, "global_pending", 256), number(value, "global_retained", 100000))
        except (KeyError, TypeError, AttributeError, ValueError) as exc:
            raise ContractError("Invalid operator policy") from exc

    def authenticate(self, header):
        token = header.removeprefix("Bearer ")
        if token == header or not TOKEN.fullmatch(token):
            return None
        presented = hashlib.sha256(token.encode("ascii")).hexdigest()
        access = None
        for item in self.owners.values():
            if hmac.compare_digest(item.submit_hash, presented):
                access = (item, "submit")
            if hmac.compare_digest(item.read_hash, presented):
                access = (item, "read")
        return access

    def allows(self, owner, request):
        runtime = request["runtime"]
        return (runtime["resource_profile"] in owner.profiles and runtime["image_digest"] == self.image_digest
                and runtime["harness_digest"] == self.harness_digest)


def number(value, field, upper):
    result = value[field]
    if type(result) is not int or not 1 <= result <= upper:
        raise ValueError("Invalid capacity")
    return result


def configured_policy():
    return Policy.load(os.environ["JUDGE_POLICY_PATH"])
