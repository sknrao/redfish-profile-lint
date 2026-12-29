"""Rules about profile metadata and conformance to the profile schema."""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

from redfish_profile_lint.jsonloc import join, parse_pointer
from redfish_profile_lint.models import Diagnostic, RuleId, Severity
from redfish_profile_lint.profile import Profile, as_dict, as_list, filename_parts
from redfish_profile_lint.schemas import ProfileSchema

SEMVER = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")


def metadata_mismatch(p: Profile) -> Iterator[Diagnostic]:
    rule = RuleId.METADATA_MISMATCH
    latest = p.schemas.latest_profile_schema
    stem, fver = filename_parts(p.path)
    name = p.data.get("ProfileName")
    ver = p.data.get("ProfileVersion")
    name_ev = latest.evidence("/properties/ProfileName")
    ver_ev = latest.evidence("/properties/ProfileVersion")
    expected = f"{name if isinstance(name, str) and re.fullmatch(r'[A-Za-z0-9_\-]+', name) else stem}.v" \
               f"{ver.replace('.', '_') if isinstance(ver, str) and SEMVER.match(ver) else (fver or '1.0.0').replace('.', '_')}.json"

    if not isinstance(name, str):
        yield p.diag(rule, Severity.ERROR, "", name, name_ev, "ProfileName is missing.",
                     f"Add ProfileName \"{stem}\".")
    elif name != stem:
        yield p.diag(rule, Severity.ERROR, "/ProfileName", name, name_ev,
                     f"ProfileName \"{name}\" does not match the file name stem \"{stem}\".",
                     f"Set ProfileName to \"{stem}\" or rename the file to {expected}.")

    if not isinstance(ver, str):
        yield p.diag(rule, Severity.ERROR, "", ver, ver_ev, "ProfileVersion is missing.",
                     f"Add ProfileVersion \"{fver or '1.0.0'}\".")
    elif not SEMVER.match(ver):
        yield p.diag(rule, Severity.ERROR, "/ProfileVersion", ver, ver_ev,
                     f"ProfileVersion \"{ver}\" is not in <major>.<minor>.<errata> format.",
                     f"Write the version as \"{fver or re.sub(r'[^0-9]+', '.', ver).strip('.')}\".")
    elif fver is None:
        yield p.diag(rule, Severity.WARNING, "/ProfileVersion", ver, ver_ev,
                     f"The file name does not include ProfileVersion {ver}.",
                     f"Rename the file to {expected}.")
    elif fver != ver:
        yield p.diag(rule, Severity.ERROR, "/ProfileVersion", ver, ver_ev,
                     f"ProfileVersion {ver} does not match the file name version {fver}.",
                     f"Set ProfileVersion to \"{fver}\" or rename the file to {expected}.")


# --- vocabulary of a profile schema -------------------------------------

def _context_node(s: ProfileSchema, ctx: str) -> tuple[dict, str]:
    if ctx == "root":
        return s.body, ""
    if ctx == "Protocol":
        return s.resolve(as_dict(s.body.get("properties", {}).get("Protocol")), "/properties/Protocol")
    if ctx == "Parameter":
        act, aptr = s.resolve(as_dict(s.body.get("definitions", {}).get("ActionProfile")),
                              "/definitions/ActionProfile")
        params = as_dict(as_dict(act.get("properties")).get("Parameters"))
        for pat, sub in as_dict(params.get("patternProperties")).items():
            return s.resolve(sub, join(aptr, "properties", "Parameters", "patternProperties", pat))
        return {}, aptr
    return s.resolve(as_dict(s.body.get("definitions", {}).get(ctx)), join("/definitions", ctx))


def _keywords(s: ProfileSchema, ctx: str) -> dict[str, tuple[dict, str]]:
    node, ptr = _context_node(s, ctx)
    out = {}
    for k, v in as_dict(node.get("properties")).items():
        if isinstance(v, dict):
            out[k] = s.resolve(v, join(ptr, "properties", k))
    if ctx == "ResourceProfile" and "ResourceUseCases" in s.body.get("definitions", {}):
        uc, uptr = _context_node(s, "ResourceUseCases")
        for k, v in as_dict(uc.get("properties")).items():
            out.setdefault(k, s.resolve(v, join(uptr, "properties", k)))
    return out


def _vocabulary(p: Profile) -> Iterator[tuple[str, str, dict]]:
    """Yield (context, pointer, object) for every profile object with schema-defined keywords."""
    yield "root", "", p.data
    if isinstance(p.data.get("Protocol"), dict):
        yield "Protocol", "/Protocol", p.data["Protocol"]
    for name, body in p.resources.items():
        if isinstance(body, dict) and "UseCases" in body:
            yield "ResourceProfile", join("/Resources", name), body
    for r in p.resource_entries():
        yield "ResourceProfile", r.pointer, r.body
        for i, c in enumerate(as_list(r.body.get("ConditionalRequirements"))):
            if isinstance(c, dict):
                yield "Condition", join(r.pointer, "ConditionalRequirements", i), c
        for prop in p.property_entries(r):
            yield "PropertyProfile", prop.pointer, prop.body
            for i, c in enumerate(as_list(prop.body.get("ConditionalRequirements"))):
                if isinstance(c, dict):
                    yield "Condition", join(prop.pointer, "ConditionalRequirements", i), c
        for _, aptr, act in p.actions(r):
            yield "ActionProfile", aptr, act
            for pname, par in as_dict(act.get("Parameters")).items():
                if isinstance(par, dict):
                    yield "Parameter", join(aptr, "Parameters", pname), par
    for name, body in as_dict(p.data.get("Registries")).items():
        if isinstance(body, dict):
            yield "RegistryProfile", join("/Registries", name), body


def stale_schema_definition(p: Profile) -> Iterator[Diagnostic]:
    rule = RuleId.STALE_SCHEMA_DEFINITION
    declared = p.data.get("SchemaDefinition")
    latest = p.schemas.latest_profile_schema
    schema = p.schemas.profile_schema(declared) if isinstance(declared, str) else None
    if schema is None:
        yield p.diag(rule, Severity.ERROR, "/SchemaDefinition" if "SchemaDefinition" in p.data else "", declared,
                     latest.evidence(),
                     f"SchemaDefinition {declared!r} does not name a published RedfishInteroperabilityProfile schema.",
                     f"Declare a published schema such as \"{latest.name}\".")
        return

    accepted = p.schemas.errata(schema)
    cache: dict[tuple, dict] = {}

    def kw(s: ProfileSchema, ctx: str) -> dict:
        key = (s.version, ctx)
        if key not in cache:
            cache[key] = _keywords(s, ctx)
        return cache[key]

    def defines(s: ProfileSchema, ctx: str, key: str, value: Any = None, check_value: bool = False) -> bool:
        table = kw(s, ctx)
        if key not in table:
            return False
        if not check_value:
            return True
        enum = table[key][0].get("enum")
        return not isinstance(enum, list) or value in enum

    newer = [s for v, s in p.schemas.profile_schemas.items() if v > accepted[-1].version]
    seen: dict[tuple[str, str, Any], list[str]] = {}
    for ctx, ptr, body in _vocabulary(p):
        for key, value in body.items():
            if not any(defines(s, ctx, key) for s in accepted):
                if defines(latest, ctx, key):
                    seen.setdefault((ctx, key, None), []).append(join(ptr, key))
                continue
            if isinstance(value, str) and not any(defines(s, ctx, key, value, True) for s in accepted):
                if defines(latest, ctx, key, value, True):
                    seen.setdefault((ctx, key, value), []).append(join(ptr, key))

    for (ctx, key, value), ptrs in seen.items():
        first = next((s for s in newer if defines(s, ctx, key, value, value is not None)), latest)
        _, ev = kw(first, ctx)[key]
        what = f"{key}" if value is None else f"{key} value \"{value}\""
        more = f" ({len(ptrs)} occurrences)" if len(ptrs) > 1 else ""
        yield p.diag(rule, Severity.WARNING, ptrs[0], key if value is None else value, first.evidence(ev),
                     f"{what} in {ctx} is not defined by {schema.name}; it was introduced in {first.name}{more}.",
                     f"Raise SchemaDefinition to at least \"{first.name}\".")


def invalid_action_parameter_keyword(p: Profile) -> Iterator[Diagnostic]:
    rule = RuleId.INVALID_ACTION_PARAMETER_KEYWORD
    latest = p.schemas.latest_profile_schema
    allowed = _keywords(latest, "Parameter")
    _, pptr = _context_node(latest, "Parameter")
    for r in p.resource_entries():
        for _, aptr, act in p.actions(r):
            for pname, par in as_dict(act.get("Parameters")).items():
                for key, value in as_dict(par).items():
                    if key in allowed:
                        continue
                    yield p.diag(rule, Severity.ERROR, join(aptr, "Parameters", pname, key), value,
                                 latest.evidence(join(pptr, "properties")),
                                 f"Action parameter {pname} uses \"{key}\", which is not an action parameter keyword.",
                                 f"Use one of {', '.join(sorted(allowed))} instead of {key}.")


# --- structural validation ----------------------------------------------

_TYPES = {
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "string": lambda v: isinstance(v, str),
    "boolean": lambda v: isinstance(v, bool),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "number": lambda v: isinstance(v, int | float) and not isinstance(v, bool),
    "null": lambda v: v is None,
}


def _validate(s: ProfileSchema, value: Any, node: dict, sptr: str, ptr: str) -> Iterator[tuple[str, Any, str, str, str]]:
    node, sptr = s.resolve(node, sptr)
    if "oneOf" in node:
        alts = [s.resolve(a, join(sptr, "oneOf", i)) for i, a in enumerate(node["oneOf"])]
        pick = alts[0]
        for a in alts:
            req = a[0].get("required") or []
            if req and isinstance(value, dict) and all(k in value for k in req):
                pick = a
                break
        yield from _validate(s, value, pick[0], pick[1], ptr)
        return
    t = node.get("type")
    if t is not None:
        types = t if isinstance(t, list) else [t]
        if not any(_TYPES.get(x, lambda v: True)(value) for x in types):
            yield ptr, value, join(sptr, "type"), f"expected {' or '.join(types)}", \
                f"Replace this value with a JSON {' or '.join(types)}."
            return
    if isinstance(node.get("enum"), list) and value not in node["enum"]:
        yield ptr, value, join(sptr, "enum"), "value is not one of the allowed values", \
            f"Use one of {', '.join(map(str, node['enum']))}."
    if isinstance(value, str) and isinstance(node.get("pattern"), str) and not re.search(node["pattern"], value):
        yield ptr, value, join(sptr, "pattern"), f"value does not match {node['pattern']}", \
            "Rewrite the value in the required format."
    if isinstance(value, int | float) and not isinstance(value, bool) and "minimum" in node and value < node["minimum"]:
        yield ptr, value, join(sptr, "minimum"), f"value is below {node['minimum']}", \
            f"Use a value of at least {node['minimum']}."
    if isinstance(value, list) and isinstance(node.get("items"), dict):
        for i, item in enumerate(value):
            yield from _validate(s, item, node["items"], join(sptr, "items"), join(ptr, i))
    if isinstance(value, dict):
        props = as_dict(node.get("properties"))
        pats = as_dict(node.get("patternProperties"))
        for k in node.get("required") or []:
            if k not in value:
                yield ptr, k, join(sptr, "required"), f"missing required key {k}", f"Add {k}."
        for k, v in value.items():
            cptr = join(ptr, k)
            if isinstance(props.get(k), dict):
                yield from _validate(s, v, props[k], join(sptr, "properties", k), cptr)
                continue
            matched = [pat for pat in pats if re.search(pat, k)]
            for pat in matched:
                yield from _validate(s, v, pats[pat], join(sptr, "patternProperties", pat), cptr)
            if not matched and node.get("additionalProperties") is False:
                yield cptr, k, join(sptr, "additionalProperties"), f"unknown key {k}", \
                    f"Remove {k} or rename it to a defined keyword."


def invalid_profile_structure(p: Profile) -> Iterator[Diagnostic]:
    rule = RuleId.INVALID_PROFILE_STRUCTURE
    s = p.schemas.latest_profile_schema
    for ptr, value, sptr, msg, fix in _validate(s, p.data, s.body, "", ""):
        tokens = parse_pointer(ptr)
        if tokens == ["ProfileVersion"]:
            continue  # reported by METADATA_MISMATCH
        if len(tokens) >= 3 and tokens[-3] == "Parameters" and sptr.endswith("/additionalProperties"):
            continue  # reported by INVALID_ACTION_PARAMETER_KEYWORD
        if len(tokens) >= 2 and tokens[-2] == "PropertyRequirements" and tokens[-1] in (
                "Purpose", "ReadRequirement", "WriteRequirement", "ConditionalRequirements", "MinCount", "Values"):
            msg = f"{tokens[-1]} is nested inside PropertyRequirements"
            fix = f"Move {tokens[-1]} up to the enclosing entry."
        yield p.diag(rule, Severity.ERROR, ptr, value, s.evidence(sptr), f"Invalid profile structure: {msg}.", fix)
