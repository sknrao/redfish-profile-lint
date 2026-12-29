"""Rules checked against the Redfish JSON schemas."""

from __future__ import annotations

import difflib
from collections.abc import Iterator

from redfish_profile_lint.jsonloc import join, parse_pointer
from redfish_profile_lint.models import Diagnostic, RuleId, Severity
from redfish_profile_lint.profile import Profile, ResourceEntry, as_dict, as_list, conditions
from redfish_profile_lint.schemas import PropertyInfo, SchemaIndex, display

WRITE_LEVELS = {"Mandatory", "Recommended", "Supported"}
NON_LITERAL = {"Pattern", "Absent", "Present", "LinkToResource"}
USE_CASE_KEYS = {
    "ChassisType": ("Chassis", "ChassisType"),
    "DriveProtocol": ("Drive", "Protocol"),
    "MemoryType": ("Memory", "MemoryType"),
    "PortProtocol": ("Port", "Protocol"),
    "ProcessorType": ("Processor", "ProcessorType"),
}


def _suggest(name: str, options: list[str]) -> str | None:
    lower = {o.lower(): o for o in options}
    if name.lower() in lower:
        return lower[name.lower()]
    close = difflib.get_close_matches(name, options, n=1, cutoff=0.75)
    return close[0] if close else None


def _fix(name: str, options: list[str], what: str) -> str:
    s = _suggest(name, options)
    return f"Rename {name} to {s}." if s else f"Remove {name} or replace it with a defined {what}."


def compare_target(schemas: SchemaIndex, resource: str, scope: tuple[str, ...], ref: str) -> PropertyInfo | None:
    """Resolve CompareProperty: a JSON Pointer from the root, or a name searched upwards."""
    if ref.startswith("/"):
        path = tuple(t for t in parse_pointer(ref) if not t.isdigit())
        return schemas.prop(resource, path) if path else None
    parts = tuple(ref.split("/"))
    for depth in range(len(scope), -1, -1):
        info = schemas.prop(resource, (*scope[:depth], *parts))
        if info:
            return info
    return None


def _known(p: Profile) -> Iterator[ResourceEntry]:
    for r in p.resource_entries():
        if not p.external(r) and p.schemas.has_resource(r.name):
            yield r


def unknown_schema_or_property(p: Profile) -> Iterator[Diagnostic]:
    rule = RuleId.UNKNOWN_SCHEMA_OR_PROPERTY
    s = p.schemas
    reported: set[str] = set()
    for r in p.resource_entries():
        if p.external(r):
            continue
        if not s.has_resource(r.name):
            if r.name not in reported:
                reported.add(r.name)
                yield p.diag(rule, Severity.ERROR, join("/Resources", r.name), r.name, display(s.json_dir),
                             f"Resource {r.name} is not a Redfish schema.",
                             _fix(r.name, s.resource_names, "Redfish schema name"))
            continue
        missing: set[tuple[str, ...]] = set()
        for prop in p.property_entries(r):
            if prop.path[:-1] in missing:
                missing.add(prop.path)
                continue
            if s.prop(r.name, prop.path) is None:
                missing.add(prop.path)
                names, ev, is_open = s.container(r.name, prop.path[:-1])
                if is_open:
                    continue
                where = ".".join((r.name, *prop.path[:-1]))
                yield p.diag(rule, Severity.ERROR, prop.pointer, prop.name, ev,
                             f"{where} has no property {prop.name} in any Redfish schema version.",
                             _fix(prop.name, names, f"property of {where}"))
        for name, aptr, act in p.actions(r):
            if s.action(r.name, name) is None:
                _, ev, _ = s.container(r.name, ())
                yield p.diag(rule, Severity.ERROR, aptr, name, ev,
                             f"{r.name} has no action {name} in any Redfish schema version.",
                             _fix(name, s.action_names(r.name), f"action of {r.name}"))
                continue
            for pname in as_dict(act.get("Parameters")):
                if s.parameter(r.name, name, pname) is None:
                    node = s.action(r.name, name)[-1]
                    yield p.diag(rule, Severity.ERROR, join(aptr, "Parameters", pname), pname, s.evidence(node),
                                 f"{r.name}.{name} has no parameter {pname} in any Redfish schema version.",
                                 _fix(pname, s.parameter_names(r.name, name), "parameter"))
        for scope, ptr, body in [((), r.pointer, r.body),
                                 *((q.path[:-1], q.pointer, q.body) for q in p.property_entries(r)
                                   if q.path not in missing)]:
            for cptr, c in conditions(body, ptr):
                ref = c.get("CompareProperty")
                if isinstance(ref, str) and compare_target(s, r.name, scope, ref) is None:
                    names, ev, _ = s.container(r.name, scope)
                    yield p.diag(rule, Severity.ERROR, join(cptr, "CompareProperty"), ref, ev,
                                 f"CompareProperty {ref} does not exist on {r.name}.",
                                 _fix(ref, names, f"property of {r.name}"))
        key = r.body.get("UseCaseKeyProperty")
        if isinstance(key, str) and r.body.get("UseCaseType") not in USE_CASE_KEYS \
                and compare_target(s, r.name, (), key) is None:
            names, ev, _ = s.container(r.name, ())
            yield p.diag(rule, Severity.ERROR, join(r.pointer, "UseCaseKeyProperty"), key, ev,
                         f"UseCaseKeyProperty {key} does not exist on {r.name}.",
                         _fix(key, names, f"property of {r.name}"))


def write_on_readonly_property(p: Profile) -> Iterator[Diagnostic]:
    rule = RuleId.WRITE_ON_READONLY_PROPERTY
    for r in _known(p):
        for prop in p.property_entries(r):
            info = p.schemas.prop(r.name, prop.path)
            if not info or not info.readonly:
                continue
            for ptr, body in [(prop.pointer, prop.body), *conditions(prop.body, prop.pointer)]:
                level = body.get("WriteRequirement")
                if isinstance(level, str) and level in WRITE_LEVELS:
                    where = ".".join((r.name, *prop.path))
                    yield p.diag(rule, Severity.ERROR, join(ptr, "WriteRequirement"), level,
                                 info.readonly_evidence or info.evidence,
                                 f"{where} is read-only in every Redfish schema version but has "
                                 f"WriteRequirement {level}.",
                                 "Remove WriteRequirement or move it to the writable counterpart of this property.")


def _check_values(p: Profile, info: PropertyInfo | None, ptr: str, values, comparison, label: str):
    if not info or info.enum is None or comparison in NON_LITERAL:
        return
    for i, v in enumerate(as_list(values)):
        if isinstance(v, str) and v not in info.enum:
            options = sorted(info.enum)
            s = _suggest(v, options)
            yield p.diag(RuleId.INVALID_ENUM_OR_COMPARE_VALUE, Severity.ERROR, join(ptr, i), v,
                         info.enum_evidence or info.evidence,
                         f"\"{v}\" is not a defined value of {label}.",
                         f"Replace \"{v}\" with \"{s}\"." if s else
                         f"Remove \"{v}\" or use a defined value such as {', '.join(options[:6])}.")


def _check_conditions(p: Profile, r: ResourceEntry, scope, ptr, body, own: PropertyInfo | None, label: str):
    for cptr, c in conditions(body, ptr):
        ref = c.get("CompareProperty")
        if isinstance(ref, str):
            target = compare_target(p.schemas, r.name, scope, ref)
            yield from _check_values(p, target, join(cptr, "CompareValues"), c.get("CompareValues"),
                                     c.get("CompareType"), ref)
        yield from _check_values(p, own, join(cptr, "Values"), c.get("Values"), c.get("Comparison"), label)


def invalid_enum_or_compare_value(p: Profile) -> Iterator[Diagnostic]:
    s = p.schemas
    for r in _known(p):
        yield from _check_conditions(p, r, (), r.pointer, r.body, None, r.name)
        if r.use_case:
            kind = r.body.get("UseCaseType")
            if kind in USE_CASE_KEYS:
                res, key = USE_CASE_KEYS[kind]
                info, label = s.prop(res, (key,)), f"{res}.{key}"
            else:
                key = r.body.get("UseCaseKeyProperty")
                info = compare_target(s, r.name, (), key) if isinstance(key, str) else None
                label = f"{r.name}.{key}"
            yield from _check_values(p, info, join(r.pointer, "UseCaseKeyValues"), r.body.get("UseCaseKeyValues"),
                                     r.body.get("UseCaseComparison"), label)
        for prop in p.property_entries(r):
            info = s.prop(r.name, prop.path)
            if not info:
                continue
            label = ".".join((r.name, *prop.path))
            yield from _check_values(p, info, join(prop.pointer, "Values"), prop.body.get("Values"),
                                     prop.body.get("Comparison"), label)
            yield from _check_values(p, info, join(prop.pointer, "MinSupportValues"),
                                     prop.body.get("MinSupportValues"), None, label)
            yield from _check_conditions(p, r, prop.path[:-1], prop.pointer, prop.body, info, label)
        for name, aptr, act in p.actions(r):
            for pname, par in as_dict(act.get("Parameters")).items():
                info = s.parameter(r.name, name, pname)
                for k in ("ParameterValues", "RecommendedValues"):
                    yield from _check_values(p, info, join(aptr, "Parameters", pname, k), as_dict(par).get(k),
                                             None, f"{r.name}.{name}({pname})")
