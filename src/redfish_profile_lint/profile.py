"""A parsed profile and traversal helpers shared by the rules."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from redfish_profile_lint.jsonloc import Locator, join
from redfish_profile_lint.models import Diagnostic, Maturity, RuleId, Severity
from redfish_profile_lint.schemas import SchemaIndex

FILENAME = re.compile(r"^(?P<name>.+?)(?:\.v?(?P<ver>\d+(?:[._]\d+)*))?\.json$")


def as_dict(v: Any) -> dict:
    return v if isinstance(v, dict) else {}


def as_list(v: Any) -> list:
    return v if isinstance(v, list) else []


def version_of(value: Any) -> tuple[int, ...] | None:
    if not isinstance(value, str) or not re.fullmatch(r"\d+(\.\d+)*", value):
        return None
    parts = [int(p) for p in value.split(".")]
    return tuple(parts + [0] * (3 - len(parts)))


def read_level(body: dict) -> str:
    level = body.get("ReadRequirement")
    return level if isinstance(level, str) else "Mandatory"


def conditions(body: dict, ptr: str) -> Iterator[tuple[str, dict]]:
    for i, c in enumerate(as_list(body.get("ConditionalRequirements"))):
        if isinstance(c, dict):
            yield join(ptr, "ConditionalRequirements", i), c


def filename_parts(path: Path) -> tuple[str, str | None]:
    m = FILENAME.match(path.name)
    if not m:
        return path.stem, None
    ver = m["ver"]
    return m["name"], ver.replace("_", ".") if ver else None


@dataclass(frozen=True)
class ResourceEntry:
    name: str
    pointer: str
    body: dict
    use_case: bool = False


@dataclass(frozen=True)
class PropertyEntry:
    resource: ResourceEntry
    path: tuple[str, ...]
    pointer: str
    body: dict
    ancestors: tuple[dict, ...]

    @property
    def name(self) -> str:
        return self.path[-1]


@dataclass
class Profile:
    path: Path
    file_path: str
    maturity: Maturity
    data: dict
    locator: Locator
    schemas: SchemaIndex
    required: list[Profile] = field(default_factory=list)

    @property
    def stem(self) -> str:
        return filename_parts(self.path)[0]

    @property
    def resources(self) -> dict:
        return as_dict(self.data.get("Resources"))

    def resource_entries(self) -> Iterator[ResourceEntry]:
        for name, body in self.resources.items():
            if not isinstance(body, dict):
                continue
            ptr = join("/Resources", name)
            if "UseCases" in body:
                for i, uc in enumerate(as_list(body["UseCases"])):
                    if isinstance(uc, dict):
                        yield ResourceEntry(name, join(ptr, "UseCases", i), uc, True)
            else:
                yield ResourceEntry(name, ptr, body)

    def property_entries(self, entry: ResourceEntry) -> Iterator[PropertyEntry]:
        def walk(body: dict, ptr: str, path: tuple[str, ...], anc: tuple[dict, ...]) -> Iterator[PropertyEntry]:
            for name, child in as_dict(body.get("PropertyRequirements")).items():
                if not isinstance(child, dict):
                    continue
                cptr = join(ptr, "PropertyRequirements", name)
                cpath = (*path, name)
                yield PropertyEntry(entry, cpath, cptr, child, anc)
                yield from walk(child, cptr, cpath, (*anc, child))

        yield from walk(entry.body, entry.pointer, (), (entry.body,))

    def all_properties(self) -> Iterator[PropertyEntry]:
        for r in self.resource_entries():
            yield from self.property_entries(r)

    def actions(self, entry: ResourceEntry) -> Iterator[tuple[str, str, dict]]:
        for name, body in as_dict(entry.body.get("ActionRequirements")).items():
            if isinstance(body, dict):
                yield name, join(entry.pointer, "ActionRequirements", name), body

    def external(self, entry: ResourceEntry) -> bool:
        repo = entry.body.get("Repository")
        return isinstance(repo, str) and "redfish.dmtf.org/schemas" not in repo

    def diag(self, rule: RuleId, severity: Severity, pointer: str, value: Any, evidence: str,
             message: str, remediation: str) -> Diagnostic:
        return Diagnostic(rule_id=rule, severity=severity, file_path=self.file_path, maturity=self.maturity,
                          json_pointer=pointer, line_number=self.locator.line(pointer), offending_value=value,
                          schema_evidence_path=evidence, message=message, remediation=remediation)
