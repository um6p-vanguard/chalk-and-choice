"""Pure WP09 v1 marking over immutable, normalized data."""
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP, localcontext
import re

RULE_VERSION = "native.v1"
UNIT = Decimal("0.0001")
ZERO = Decimal(0)
ONE = Decimal(1)
NUMERIC = re.compile(r"-?(?:0|[1-9][0-9]{0,6})(?:\.[0-9]{1,12})?")
AUTO_KINDS = frozenset(("numeric", "mcq", "multi_select", "short_answer"))


class FrozenInputError(ValueError):
    """The authored or submitted inputs cannot be evaluated consistently."""


def finite_decimal(value):
    if not isinstance(value, str) or not NUMERIC.fullmatch(value):
        raise ValueError("Invalid finite decimal")
    try:
        result = Decimal(value)
    except InvalidOperation:
        raise ValueError("Invalid finite decimal") from None
    if not result.is_finite() or abs(result) > 1000000:
        raise ValueError("Decimal outside the contract")
    return result


def numeric(schema, key, value):
    mode = key["comparison"]
    if schema["format"] not in ("exact", "decimal") or mode not in ("exact", "decimal", "tolerance"):
        raise FrozenInputError("Unsupported numeric mode")
    expected = finite_decimal(key["answer"])
    if mode == "tolerance":
        atol, rtol = finite_decimal(key["atol"]), finite_decimal(key["rtol"])
        if atol < 0 or rtol < 0:
            raise FrozenInputError("Invalid tolerance")
    elif {"atol", "rtol"} & key.keys():
        raise FrozenInputError("Unexpected tolerance")
    try:
        actual = finite_decimal(value)
    except ValueError:
        return None
    if mode != "tolerance":
        return ONE if actual == expected else ZERO
    with localcontext() as ctx:
        ctx.prec = 48
        return ONE if abs(actual - expected) <= atol + rtol * abs(expected) else ZERO


def choices(kind, schema, public, key, value):
    allowed = {row["id"] for row in public["choices"]}
    correct = set(key["correct_ids"])
    mode = key["partial_credit"]
    minimum, maximum = schema["min_choices"], schema["max_choices"]
    if not correct or not correct <= allowed or not 1 <= minimum <= maximum <= len(allowed):
        raise FrozenInputError("Invalid frozen choice policy")
    if mode not in ("all_or_nothing", "proportional_no_penalty") or (
        kind == "mcq" and (mode != "all_or_nothing" or maximum != 1 or len(correct) != 1)
    ):
        raise FrozenInputError("Unsupported choice policy")
    if not isinstance(value, list) or not minimum <= len(value) <= maximum:
        return None
    if any(not isinstance(item, str) or item not in allowed for item in value) or len(set(value)) != len(value):
        return None
    selected = set(value)
    if mode == "proportional_no_penalty":
        with localcontext() as ctx:
            ctx.prec = 48
            return Decimal(len(selected & correct)) / Decimal(len(correct))
    return ONE if selected == correct else ZERO


def short_answer(schema, key, value):
    mode = key["normalization"]
    if mode not in ("exact", "trim_casefold"):
        raise FrozenInputError("Unsupported text normalization")
    if not isinstance(value, str) or len(value) > schema["max_length"]:
        return None
    if mode == "trim_casefold":
        return ONE if value.strip().casefold() in {item.strip().casefold() for item in key["answers"]} else ZERO
    return ONE if value in key["answers"] else ZERO


def grade(kind, schema, public, key, criteria, maximum, value, *, present):
    """Return (outcome, score, criteria). Missing rows and saved blanks stay distinct."""
    absent = "unanswered" if not present else "blank" if (
        kind == "short_answer" and isinstance(value, str) and not value.strip()
    ) else None
    automatic = key["evaluation"] == "automatic"
    if automatic and kind not in AUTO_KINDS:
        raise FrozenInputError("Unsupported automatic contract")
    if not automatic or len(criteria) != 1 or criteria[0]["evaluation"] != "automatic":
        return absent or "manual", None, {
            criterion["key"]: {"outcome": absent or "manual", "score": None}
            for criterion in criteria
        }

    if kind == "numeric":
        fraction = numeric(schema, key, value)
    elif kind in ("mcq", "multi_select"):
        fraction = choices(kind, schema, public, key, value)
    else:
        fraction = short_answer(schema, key, value)
    if absent:
        outcome, score = absent, ZERO
    elif fraction is None:
        outcome, score = "invalid", None
    else:
        outcome = "correct" if fraction == ONE else "incorrect" if fraction == ZERO else "partial"
        with localcontext() as ctx:
            ctx.prec = 48
            score = (maximum * fraction).quantize(UNIT, rounding=ROUND_HALF_UP)
    return outcome, score, {criteria[0]["key"]: {
        "outcome": outcome, "score": format(score, ".4f") if score is not None else None,
    }}
