"""Version-1 authoring validation, never learner-response evaluation."""
import hashlib
import json
import math
import re
from decimal import Decimal
from urllib.parse import urlsplit

from .errors import ServiceError

KINDS = {"code_script", "code_function", "code_class", "numeric", "structured", "mcq", "multi_select", "short_answer", "plot_artifact", "file_artifact"}
KEY = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")


def invalid(message="The authoring contract is invalid."):
    raise ServiceError("invalid_content", message, 422)


def canonical(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":"))


def digest(value):
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


def bounded(value, limit=32768):
    try:
        text = canonical(value)
        if len(text.encode("utf-8")) > limit:
            invalid("The content exceeds its size limit.")
        def walk(v, depth=0):
            if depth > 10:
                invalid("The content is too deeply nested.")
            if isinstance(v, dict):
                if len(v) > 100 or any(type(k) is not str for k in v): invalid()
                for item in v.values(): walk(item, depth+1)
            elif isinstance(v, list):
                if len(v) > 100: invalid()
                for item in v: walk(item, depth+1)
        walk(value)
    except (ValueError, TypeError, RecursionError):
        invalid("Use bounded JSON with finite values.")
    return value


def obj(value, required, optional=()):
    if type(value) is not dict or set(value)-set(required)-set(optional) or set(required)-set(value): invalid()


def text(value, maximum=16000, *, blank=False):
    if type(value) is not str or len(value) > maximum or (not blank and not value.strip()): invalid("Use bounded, nonempty text.")


def key(value):
    if type(value) is not str or not KEY.fullmatch(value) or value == "__part__": invalid("Use a unique stable key; __part__ is reserved for whole-part mapping.")


def decimal(value, *, signed=False, scale=4, maximum=1000000):
    pattern = rf"{'-?' if signed else ''}(?:0|[1-9][0-9]*)(?:\.[0-9]{{1,{scale}}})?"
    if type(value) is not str or not re.fullmatch(pattern,value): invalid("Use finite decimal strings; JSON numbers and exponent notation are not accepted here.")
    number = Decimal(value)
    if not number.is_finite() or abs(number) > maximum: invalid("Numeric value exceeds the allowed range.")
    return number


def schema(value):
    if type(value) is not dict or type(value.get("schema_version")) is not int or value["schema_version"] != 1: invalid("Use schema_version 1.")


def rubric(value, maximum):
    bounded(value)
    obj(value,["schema_version","criteria"])
    schema(value)
    criteria = value["criteria"]
    if type(criteria) is not list or not 1 <= len(criteria) <= 30: invalid("A rubric requires 1–30 ordered criteria.")
    seen=set(); total=Decimal(0)
    for c in criteria:
        obj(c,["key","name","description","max_points","feedback","evaluation"])
        key(c["key"])
        if c["key"] in seen: invalid("Criterion keys must be unique.")
        seen.add(c["key"]); text(c["name"],128); text(c["description"],2000,blank=True)
        if c["feedback"] not in ("public","after_review","private") or c["evaluation"] not in ("manual","automatic"): invalid()
        total += decimal(c["max_points"])
    if total != maximum: invalid("Criterion points must sum exactly to the part maximum.")


def value_type(value):
    if value not in ("integer","decimal","boolean","string","array","record"): invalid("Unknown argument or result type.")


def question(kind, prompt, response, public, marking, *, publishing=False):
    if kind not in KINDS: invalid("Unknown question kind.")
    text(prompt)
    for value in (response,public,marking): bounded(value); schema(value)
    obj(public,["schema_version","examples"],["choices"])
    if type(public["examples"]) is not list or len(public["examples"])>20: invalid()
    for example in public["examples"]: text(example,2000)
    obj(marking,["schema_version","evaluation","feedback"],["answer","comparison","atol","rtol","correct_ids","partial_credit","normalization","answers","harness_ref","manual_rubric"])
    if marking["evaluation"] not in ("manual","automatic") or marking["feedback"] not in ("public","after_review","private"): invalid()
    auto=marking["evaluation"]=="automatic"
    allowed_private={"schema_version","evaluation","feedback"}
    if kind.startswith("code_"):
        common=["schema_version","language","runtime_capability"]
        if response.get("language") not in ("python","c","cpp","java","javascript","julia","r") or response.get("runtime_capability") not in ("standard","scientific"): invalid("Select a documented language/runtime capability.")
        if kind=="code_script":
            obj(response,common+["io"])
            obj(response["io"],["entry","output","max_output_bytes"])
            if response["io"]["entry"]!="stdin" or response["io"]["output"] not in ("text","json") or type(response["io"]["max_output_bytes"]) is not int or not 1<=response["io"]["max_output_bytes"]<=65536: invalid()
        elif kind=="code_function":
            obj(response,common+["signature"])
            sig=response["signature"]; obj(sig,["name","arguments","result"]); key(sig["name"]); value_type(sig["result"])
            if type(sig["arguments"]) is not list or len(sig["arguments"])>16: invalid()
            names=set()
            for arg in sig["arguments"]:
                obj(arg,["name","type"]); key(arg["name"]); value_type(arg["type"])
                if arg["name"] in names: invalid()
                names.add(arg["name"])
        else:
            obj(response,common+["class_name","methods","fixture_shape"])
            text(response["class_name"],64)
            if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*",response["class_name"]) or response["fixture_shape"]!="ordered_method_calls": invalid()
            if type(response["methods"]) is not list or not 1<=len(response["methods"])<=16: invalid()
            names=set()
            for method in response["methods"]:
                obj(method,["name","arguments","result"]); key(method["name"]); value_type(method["result"])
                if method["name"] in names or type(method["arguments"]) is not list or len(method["arguments"])>16: invalid()
                names.add(method["name"])
                for arg in method["arguments"]: value_type(arg)
        allowed_private.update(["harness_ref","manual_rubric"])
        if not auto:
            rubric(marking.get("manual_rubric"),Decimal(1))
            if any(c["evaluation"]!="manual" for c in marking["manual_rubric"]["criteria"]): invalid("Manual code requires exclusively manual rubric criteria.")
        if auto and "harness_ref" in marking:invalid("No approved automatic harness is available in WP03; omit automatic harness metadata.")
        if not auto and marking.get("harness_ref")!="manual-review":invalid("Manual code requires the manual-review policy; arbitrary harness expressions/URLs are prohibited.")
        if publishing and auto: invalid("Automatic code publication requires a trusted frozen private test/runtime contract from later storage and Judge work. Select manual review.")
        if publishing and marking.get("harness_ref","manual-review")!="manual-review": invalid("Manual code publication must use manual-review metadata.")
    elif kind=="numeric":
        obj(response,["schema_version","format","units","nonfinite"])
        if response["format"] not in ("exact","decimal") or response["nonfinite"]!="reject": invalid()
        text(response["units"],64,blank=True)
        if auto:
            allowed_private.update(["answer","comparison","atol","rtol"])
            decimal(marking.get("answer"),signed=True,scale=12)
            if marking.get("comparison") not in ("exact","decimal","tolerance"): invalid()
            if marking["comparison"]=="tolerance":
                decimal(marking.get("atol"),scale=12); decimal(marking.get("rtol"),scale=12)
            elif "atol" in marking or "rtol" in marking: invalid("Tolerances require tolerance comparison.")
    elif kind=="structured":
        obj(response,["schema_version","shape","rank","dtype","comparator","max_elements","max_bytes","nonfinite"],["fields","atol","rtol"])
        shape=response["shape"]
        if type(shape) is not list or len(shape)>4 or any(type(n) is not int or not 1<=n<=1000 for n in shape): invalid("Use a bounded rank/shape.")
        if type(response["rank"]) is not int or response["rank"]!=len(shape): invalid("Rank must match shape.")
        count=math.prod(shape)
        if response["dtype"] not in ("float64","int64","bool","record") or response["comparator"] not in ("exact","tolerance") or response["nonfinite"]!="reject": invalid()
        for field,maximum in (("max_elements",10000),("max_bytes",262144)):
            if type(response[field]) is not int or not 1<=response[field]<=maximum: invalid()
        if count>response["max_elements"] or count*8>response["max_bytes"]: invalid("Shape exceeds element/byte bounds.")
        if response["dtype"]=="record":
            fields=response.get("fields")
            if type(fields) is not dict or not 1<=len(fields)<=20 or shape: invalid()
            for name,typ in fields.items(): key(name); value_type(typ)
        elif "fields" in response: invalid()
        if response["comparator"]=="tolerance":
            if response["dtype"]!="float64": invalid()
            decimal(response.get("atol"),scale=12); decimal(response.get("rtol"),scale=12)
        elif "atol" in response or "rtol" in response: invalid()
        if auto: invalid("Structured authoring currently requires explicit manual review; evaluation is a later work package.")
    elif kind in ("mcq","multi_select"):
        obj(response,["schema_version","min_choices","max_choices"])
        choices=public.get("choices")
        if type(choices) is not list or not 2<=len(choices)<=30: invalid()
        ids=set()
        for choice in choices:
            obj(choice,["id","text"]); key(choice["id"]); text(choice["text"],2000)
            if choice["id"] in ids: invalid("Choice identifiers must be unique.")
            ids.add(choice["id"])
        if any(type(response[n]) is not int for n in ("min_choices","max_choices")) or not 1<=response["min_choices"]<=response["max_choices"]<=len(choices): invalid()
        if kind=="mcq" and response["max_choices"]!=1: invalid()
        allowed_private.update(["correct_ids","partial_credit"])
        if marking.get("partial_credit") not in ("all_or_nothing","proportional_no_penalty"): invalid("Specify an explicit partial-credit policy.")
        correct=marking.get("correct_ids")
        if type(correct) is not list or not correct or any(type(c) is not str or c not in ids for c in correct) or len(correct)!=len(set(correct)) or (kind=="mcq" and len(correct)!=1): invalid()
        if marking["partial_credit"]=="proportional_no_penalty" and kind!="multi_select": invalid()
    elif kind=="short_answer":
        obj(response,["schema_version","max_length"])
        if type(response["max_length"]) is not int or not 1<=response["max_length"]<=16000: invalid()
        if auto:
            allowed_private.update(["normalization","answers"])
            if marking.get("normalization") not in ("exact","trim_casefold") or type(marking.get("answers")) is not list or not 1<=len(marking["answers"])<=20: invalid("Use a stated deterministic answer policy.")
            for answer in marking["answers"]: text(answer,response["max_length"])
    else:
        obj(response,["schema_version","allowed_types","max_bytes"])
        types=response["allowed_types"]
        allowed=("image/png","image/jpeg","application/pdf","text/plain","text/csv")
        if type(types) is not list or not types or any(type(t) is not str or t not in allowed for t in types) or len(types)!=len(set(types)) or type(response["max_bytes"]) is not int or not 1<=response["max_bytes"]<=10485760 or auto: invalid("Artifact metadata requires bounded safe types and manual review; uploads are not enabled.")
    if set(marking)-allowed_private: invalid("The marking contract contains fields outside this kind/evaluation policy.")
    if kind not in ("mcq","multi_select") and "choices" in public: invalid()


def resource(body, uri):
    text(body,16000,blank=True)
    if not body.strip() and not uri: invalid("Provide safe text or an allowlisted URL.")
    if uri:
        try:
            url=urlsplit(uri)
            valid=len(uri)<=2048 and url.scheme=="https" and url.hostname in ("docs.python.org","numpy.org","scipy.org","en.wikipedia.org","ocw.mit.edu") and not url.username and not url.password and url.port in (None,443) and not url.fragment
        except ValueError:valid=False
        if not valid:invalid("Use an HTTPS URL on the documented reading-source allowlist; imports are not fetched.")
