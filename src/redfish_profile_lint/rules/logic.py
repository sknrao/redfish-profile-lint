"""Rules for requirement-level logic across a profile."""

from __future__ import annotations

import re
from collections.abc import Iterator

from redfish_profile_lint.jsonloc import join, parse_pointer
from redfish_profile_lint.models import Diagnostic, RuleId, Severity
from redfish_profile_lint.profile import Profile, PropertyEntry, ResourceEntry, as_dict, as_list, read_level
from redfish_profile_lint.rules.uri import _shape

GENERIC_RESOURCES = ("Port", "PCIeDevice", "PCIeFunction", "Sensor")
DEVICE_SPECIFIC = re.compile(r"(?:^|[^a-z])nic(?:[^a-z]|$)|ethernetnic|networkadapter|networkinterface|"
                             r"cool|heatexchanger|sustainab", re.I)
REPLACEMENT_KEYS = ("ReplacesProperty", "ReplacedByProperty")


def _unconditional_mandatory(body: dict) -> bool:
    return read_level(body) == "Mandatory" and not body.get("ConditionalRequirements")


def _single(p: Profile, name: str) -> dict | None:
    body = p.resources.get(name)
    if isinstance(body, dict) and "UseCases" not in body:
        return body
    return None


def is_device_specific(p: Profile) -> bool:
    text = f"{p.path.parent.name}/{p.path.stem} {p.data.get('ProfileName') or ''}"
    return bool(DEVICE_SPECIFIC.search(text) or DEVICE_SPECIFIC.search(re.sub(r"[\s_\-]", "", text)))


def unscoped_resource_overreach(p: Profile) -> Iterator[Diagnostic]:
    if not is_device_specific(p):
        return
    latest = p.schemas.latest_profile_schema
    for name in GENERIC_RESOURCES:
        body = _single(p, name)
        if body is None or body.get("URIs") or not _unconditional_mandatory(body):
            continue
        ptr = join("/Resources", name)
        level = body.get("ReadRequirement")
        yield p.diag(RuleId.UNSCOPED_RESOURCE_OVERREACH, Severity.WARNING, ptr,
                     level if level is not None else "Mandatory (default)",
                     latest.evidence("/definitions/ResourceProfile/properties/PropertyRequirements"),
                     f"{name} is Mandatory without URIs, UseCases or ConditionalRequirements, so its requirements "
                     f"apply to every {name} instance in the service.",
                     f"Scope {name} with URIs, UseCases or ConditionalRequirements.")


def _replacement_target(p: Profile, prop: PropertyEntry) -> str | None:
    info = p.schemas.prop(prop.resource.name, prop.path)
    return info.link_target if info else None


def replaces_property_mandatory_trap(p: Profile) -> Iterator[Diagnostic]:
    latest = p.schemas.latest_profile_schema
    done: set[tuple[str, str]] = set()
    for prop in p.all_properties():
        res = prop.resource.name
        for key in REPLACEMENT_KEYS:
            ref = prop.body.get(key)
            if not isinstance(ref, str):
                continue
            # The replacement is the newer of the two links.
            if key == "ReplacesProperty":
                newer = prop.path
            elif ref.startswith("/"):
                newer = tuple(parse_pointer(ref))
            else:
                newer = (*prop.path[:-1], ref)
            info = p.schemas.prop(res, newer)
            target = info.link_target if info else None
            if not target or (prop.resource.pointer, target) in done:
                continue
            body = _single(p, target)
            if body is None or "ReadRequirement" in body or body.get("ConditionalRequirements"):
                continue
            done.add((prop.resource.pointer, target))
            siblings = as_dict(prop.ancestors[-1].get("PropertyRequirements"))
            anchor = prop.pointer
            if key == "ReplacedByProperty" and isinstance(siblings.get(newer[-1]), dict) \
                    and "ReplacesProperty" in siblings[newer[-1]]:
                anchor = join(prop.pointer.rsplit("/", 1)[0], newer[-1])
                key = "ReplacesProperty"
                ref = siblings[newer[-1]][key]
            yield p.diag(RuleId.REPLACES_PROPERTY_MANDATORY_TRAP, Severity.WARNING, join(anchor, key), ref,
                         latest.evidence(f"/definitions/PropertyProfile/properties/{key}"),
                         f"{res}.{newer[-1]} is an either-or replacement, but the {target} resource has no "
                         "ReadRequirement and defaults to Mandatory.",
                         f"Give /Resources/{target} an explicit ReadRequirement such as IfImplemented, or a "
                         "ConditionalRequirement.")


def _target_recommended(p: Profile, target: str) -> str | None:
    """The recommended resource reached through a link target."""
    body = _single(p, target)
    if body is not None:
        return target if body.get("ReadRequirement") == "Recommended" and not body.get("ConditionalRequirements") \
            else None
    if target in p.resources:
        return None
    member = p.schemas.collection_member(target)
    if member:
        mb = _single(p, member)
        if mb is not None and mb.get("ReadRequirement") == "Recommended" and not mb.get("ConditionalRequirements"):
            return member
    return None


def _uris_of(p: Profile, entry: ResourceEntry) -> list[str]:
    own = [u for u in as_list(entry.body.get("URIs")) if isinstance(u, str)]
    return own or [u.pattern for u in p.schemas.uris(entry.name) if not u.deprecated]


def _containing(p: Profile, child: ResourceEntry) -> str | None:
    """The single profiled resource that contains every URI of the child."""
    uris = _uris_of(p, child)
    if not uris:
        return None
    owners = {_shape(k): v for k, v in p.schemas.uri_owner.items()}
    parents: set[str] = set()
    for u in uris:
        segs = u.split("/")
        found = None
        for n in range(len(segs) - 1, 2, -1):
            owner = owners.get(_shape("/".join(segs[:n])))
            if owner and owner != child.name and owner in p.resources:
                found = owner
                break
        if not found:
            return None
        parents.add(found)
    return parents.pop() if len(parents) == 1 else None


def resource_link_level_conflict(p: Profile) -> Iterator[Diagnostic]:
    rule = RuleId.RESOURCE_LINK_LEVEL_CONFLICT
    s = p.schemas
    for r in p.resource_entries():
        if not s.has_resource(r.name):
            continue
        for prop in p.property_entries(r):
            if not all(_unconditional_mandatory(b) for b in (*prop.ancestors, prop.body)):
                continue
            if any(k in prop.body for k in REPLACEMENT_KEYS):
                continue
            target = _replacement_target(p, prop)
            if not target or target == r.name:
                continue
            weak = _target_recommended(p, target)
            if not weak:
                continue
            info = s.prop(r.name, prop.path)
            where = ".".join((r.name, *prop.path))
            level = prop.body.get("ReadRequirement", "Mandatory (default)")
            yield p.diag(rule, Severity.WARNING, prop.pointer, level, info.evidence,
                         f"Link {where} is Mandatory, but the {weak} resource it leads to is only Recommended.",
                         f"Align the ReadRequirement of {where} and /Resources/{weak}.")

        if r.use_case or not _unconditional_mandatory(r.body):
            continue
        parent = _containing(p, r)
        if not parent:
            continue
        pb = _single(p, parent)
        if pb is None or pb.get("ReadRequirement") != "Recommended" or pb.get("ConditionalRequirements"):
            continue
        ev = next((u.evidence for u in s.uris(r.name)), p.schemas.latest_profile_schema.evidence())
        level = r.body.get("ReadRequirement", "Mandatory (default)")
        yield p.diag(rule, Severity.WARNING, r.pointer, level, ev,
                     f"{r.name} is Mandatory, but it exists only beneath {parent}, which is only Recommended.",
                     f"Align the ReadRequirement of /Resources/{r.name} and /Resources/{parent}.")
