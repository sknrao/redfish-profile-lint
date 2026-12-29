"""Read-only index of Redfish JSON schemas, CSDL URI patterns and profile schemas."""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path
from typing import Any

from redfish_profile_lint.jsonloc import encode, parse_pointer

VERSIONED = re.compile(r"^(?P<name>[^.]+)\.v(?P<a>\d+)_(?P<b>\d+)_(?P<c>\d+)\.json$")
PROFILE_SCHEMA = re.compile(r"RedfishInteroperabilityProfile\.v(\d+)_(\d+)_(\d+)")
ANNOTATION = re.compile(r"^([a-zA-Z_][a-zA-Z0-9_]*)?@(odata|Redfish|Message)\.[a-zA-Z_][a-zA-Z0-9_]*$")


def display(path: Path) -> str:
    try:
        return path.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return path.as_posix()


@dataclass(frozen=True)
class Node:
    file: str
    pointer: str
    body: dict = field(compare=False, hash=False, repr=False)

    def child(self, *tokens: str | int, body: dict) -> Node:
        return Node(self.file, self.pointer + encode(tokens), body)


@dataclass(frozen=True)
class PropertyInfo:
    nodes: tuple[Node, ...]
    evidence: str
    readonly: bool
    readonly_evidence: str | None
    enum: frozenset[str] | None
    enum_evidence: str | None
    link_target: str | None


@dataclass(frozen=True)
class UriPattern:
    pattern: str
    evidence: str
    deprecated: bool = False


@dataclass(frozen=True)
class ProfileSchema:
    version: tuple[int, int, int]
    path: Path
    body: dict = field(compare=False, hash=False, repr=False)

    @property
    def name(self) -> str:
        return "RedfishInteroperabilityProfile.v{}_{}_{}".format(*self.version)

    def evidence(self, pointer: str = "") -> str:
        return display(self.path) + (f"#{pointer}" if pointer else "")

    def resolve(self, node: dict, pointer: str) -> tuple[dict, str]:
        while isinstance(node, dict) and "$ref" in node:
            pointer = node["$ref"].removeprefix("#")
            target: Any = self.body
            for t in parse_pointer(pointer):
                target = target.get(t) if isinstance(target, dict) else None
            if not isinstance(target, dict):
                return {}, pointer
            node = target
        return node, pointer


class SchemaIndex:
    def __init__(self, root: Path):
        self.root = Path(root)
        self.json_dir = self.root / "json-schema"
        self.csdl_dir = self.root / "csdl"
        self.profile_dir = self.root / "profiles"
        for d in (self.json_dir, self.csdl_dir, self.profile_dir):
            if not d.is_dir():
                raise FileNotFoundError(f"missing reference directory {d}")
        self._files: dict[str, dict] = {}
        self._expanded: dict[tuple[str, str], list[Node]] = {}
        self._props: dict[tuple[str, tuple[str, ...]], PropertyInfo | None] = {}
        self._roots: dict[str, tuple[Node, ...]] = {}
        self._uris: dict[str, tuple[UriPattern, ...]] = {}
        self.versions: dict[str, list[tuple[tuple[int, int, int], str]]] = {}
        self.unversioned: set[str] = set()
        for p in sorted(self.json_dir.glob("*.json")):
            m = VERSIONED.match(p.name)
            if m:
                v = (int(m["a"]), int(m["b"]), int(m["c"]))
                self.versions.setdefault(m["name"], []).append((v, p.name))
            elif p.name.count(".") == 1:
                self.unversioned.add(p.stem)
        for vs in self.versions.values():
            vs.sort()

    # JSON schema ---------------------------------------------------------
    def file(self, name: str) -> dict:
        if name not in self._files:
            path = self.json_dir / name
            self._files[name] = json.loads(path.read_text(encoding="utf-8-sig")) if path.is_file() else {}
        return self._files[name]

    def evidence(self, node: Node, *tokens: str) -> str:
        return f"{display(self.json_dir / node.file)}#{node.pointer}{encode(tokens)}"

    def _definition(self, file: str, name: str) -> Node | None:
        body = self.file(file).get("definitions", {}).get(name)
        return Node(file, encode(["definitions", name]), body) if isinstance(body, dict) else None

    def _ref(self, node: Node) -> Node | None:
        ref = node.body.get("$ref")
        if not isinstance(ref, str):
            return None
        target, _, frag = ref.partition("#")
        file = target.rsplit("/", 1)[-1] if target else node.file
        body: Any = self.file(file)
        for t in parse_pointer(frag):
            body = body.get(t) if isinstance(body, dict) else None
        return Node(file, frag, body) if isinstance(body, dict) else None

    def has_resource(self, name: str) -> bool:
        return bool(self.resource(name))

    def resource(self, name: str) -> tuple[Node, ...]:
        if name not in self._roots:
            nodes: list[Node] = []
            for _, f in self.versions.get(name, []):
                n = self._definition(f, name)
                if n and isinstance(n.body.get("properties"), dict):
                    nodes.append(n)
            if not nodes and name in self.unversioned:
                n = self._definition(f"{name}.json", name)
                if n:
                    nodes = [x for x in self._expand(n) if isinstance(x.body.get("properties"), dict)]
            self._roots[name] = tuple(nodes)
        return self._roots[name]

    @cached_property
    def resource_names(self) -> list[str]:
        return sorted(n for n in self.unversioned | set(self.versions) if n[:1].isupper())

    def _expand(self, node: Node, seen: frozenset = frozenset()) -> list[Node]:
        """Follow $ref, anyOf and array items to the concrete schema bodies."""
        key = (node.file, node.pointer)
        if key in seen:
            return []
        if key in self._expanded:
            return self._expanded[key]
        out = self._expand_uncached(node, seen)
        self._expanded[key] = out
        return out

    def _expand_uncached(self, node: Node, seen: frozenset) -> list[Node]:
        key = (node.file, node.pointer)
        seen = seen | {key}
        body = node.body
        out: list[Node] = []
        if "$ref" in body:
            target = self._ref(node)
            if target is None:
                return []
            # Unversioned roots list only the latest errata; widen to every version.
            stem = target.file.removesuffix(".json")
            if stem in self.unversioned and stem in self.versions and "anyOf" in target.body:
                defname = parse_pointer(target.pointer)[-1]
                for _, f in self.versions[stem]:
                    n = self._definition(f, defname)
                    if n:
                        out.extend(self._expand(n, seen))
                if out:
                    return out
            return self._expand(target, seen)
        for comb in ("anyOf", "oneOf", "allOf"):
            for i, alt in enumerate(body.get(comb) or []):
                if isinstance(alt, dict) and alt.get("type") != "null" \
                        and not str(alt.get("$ref", "")).endswith("/definitions/idRef"):
                    out.extend(self._expand(node.child(comb, i, body=alt), seen))
        if isinstance(body.get("items"), dict):
            out.extend(self._expand(node.child("items", body=body["items"]), seen))
            return out
        if out and "properties" not in body and "enum" not in body:
            return out
        return [node, *out]

    def _children(self, nodes: tuple[Node, ...]) -> list[Node]:
        seen: set[tuple[str, str]] = set()
        out = []
        for n in nodes:
            for x in self._expand(n):
                k = (x.file, x.pointer)
                if k not in seen:
                    seen.add(k)
                    out.append(x)
        return out

    def _is_link(self, node: Node) -> str | None:
        body = node.body
        if "excerptCopy" in body:
            return None
        cands = [body]
        if isinstance(body.get("items"), dict):
            cands.append(body["items"])
        for c in list(cands):
            cands.extend(a for a in c.get("anyOf") or [] if isinstance(a, dict))
        for c in cands:
            ref = c.get("$ref")
            if not isinstance(ref, str) or "excerptCopy" in c:
                continue
            target, _, frag = ref.partition("#")
            file = target.rsplit("/", 1)[-1]
            stem = file.removesuffix(".json")
            if stem in self.unversioned and frag == f"/definitions/{stem}":
                root = self.file(file).get("definitions", {}).get(stem, {})
                if any(isinstance(a, dict) and str(a.get("$ref", "")).endswith("/definitions/idRef")
                       for a in root.get("anyOf") or []):
                    return stem
        return None

    @cached_property
    def _annotations(self) -> list[Node]:
        files = [f for _, f in self.versions.get("redfish-payload-annotations", [])]
        if not files and (self.json_dir / "redfish-payload-annotations-v1.json").is_file():
            files = ["redfish-payload-annotations-v1.json"]
        return [Node(f, "", self.file(f)) for f in files]

    def prop(self, resource: str, path: tuple[str, ...]) -> PropertyInfo | None:
        key = (resource, path)
        if key in self._props:
            return self._props[key]
        if len(path) == 1:
            parents = self.resource(resource)
        else:
            up = self.prop(resource, path[:-1])
            parents = up.nodes if up else ()
        name = path[-1]
        found: list[Node] = []
        containers = self._children(parents)
        for c in containers:
            props = c.body.get("properties")
            if isinstance(props, dict) and isinstance(props.get(name), dict):
                found.append(c.child("properties", name, body=props[name]))
        if not found and containers and ANNOTATION.match(name):
            for a in self._annotations:
                props = a.body.get("properties") or {}
                if isinstance(props.get(name), dict):
                    found.append(a.child("properties", name, body=props[name]))
                    continue
                for pat, sub in (a.body.get("patternProperties") or {}).items():
                    if isinstance(sub, dict) and re.search(pat, name):
                        found.append(a.child("patternProperties", pat, body=sub))
                        break
            if not found:
                c = containers[-1]
                for pat, sub in (c.body.get("patternProperties") or {}).items():
                    if isinstance(sub, dict) and re.search(pat, name):
                        found.append(c.child("patternProperties", pat, body=sub))
                        break
        info = self._info(tuple(found)) if found else None
        self._props[key] = info
        return info

    def _info(self, nodes: tuple[Node, ...]) -> PropertyInfo:
        last = nodes[-1]
        readonly = all(n.body.get("readonly") is True for n in nodes)
        values: set[str] = set()
        enum_node: Node | None = None
        free = False
        for x in self._children(nodes):
            if isinstance(x.body.get("enum"), list):
                values.update(v for v in x.body["enum"] if isinstance(v, str))
                enum_node = x
            else:
                free = True
        enum = frozenset(values) if enum_node and not free else None
        link = next((t for n in reversed(nodes) if (t := self._is_link(n))), None)
        return PropertyInfo(
            nodes=nodes,
            evidence=self.evidence(last),
            readonly=readonly,
            readonly_evidence=self.evidence(last, "readonly") if readonly else None,
            enum=enum,
            enum_evidence=self.evidence(enum_node, "enum") if enum is not None and enum_node else None,
            link_target=link,
        )

    def container(self, resource: str, path: tuple[str, ...]) -> tuple[list[str], str, bool]:
        """Known child names, an evidence path and whether the container is open."""
        if path:
            up = self.prop(resource, path)
            nodes = up.nodes if up else ()
        else:
            nodes = self.resource(resource)
        cs = self._children(nodes)
        names: set[str] = set()
        is_open = False
        for c in cs:
            names.update((c.body.get("properties") or {}).keys())
            if c.body.get("additionalProperties") is True:
                is_open = True
        ev = self.evidence(cs[-1]) if cs else display(self.json_dir)
        return sorted(names), ev, is_open

    def action(self, resource: str, action: str) -> tuple[Node, ...] | None:
        key = action if action.startswith("#") else f"#{resource}.{action}"
        acts = self.prop(resource, ("Actions",))
        if acts is None:
            return None
        found = []
        for c in self._children(acts.nodes):
            props = c.body.get("properties") or {}
            if isinstance(props.get(key), dict):
                found.extend(self._expand(c.child("properties", key, body=props[key])))
        return tuple(found) or None

    def action_names(self, resource: str) -> list[str]:
        names, _, _ = self.container(resource, ("Actions",))
        return [n.split(".", 1)[1] for n in names if n.startswith("#") and "." in n]

    def parameter(self, resource: str, action: str, param: str) -> PropertyInfo | None:
        nodes = self.action(resource, action) or ()
        found = tuple(n.child("parameters", param, body=n.body["parameters"][param]) for n in nodes
                      if isinstance((n.body.get("parameters") or {}).get(param), dict))
        return self._info(found) if found else None

    def parameter_names(self, resource: str, action: str) -> list[str]:
        return sorted({p for n in self.action(resource, action) or () for p in (n.body.get("parameters") or {})})

    def collection_member(self, resource: str) -> str | None:
        if not resource.endswith("Collection"):
            return None
        m = self.prop(resource, ("Members",))
        return m.link_target if m else None

    # CSDL ----------------------------------------------------------------
    def uris(self, resource: str) -> tuple[UriPattern, ...]:
        if resource in self._uris:
            return self._uris[resource]
        path = self.csdl_dir / f"{resource}_v1.xml"
        if not path.is_file():
            cands = sorted(self.csdl_dir.glob(f"{resource}_v*.xml"))
            path = cands[-1] if cands else path
        out: list[UriPattern] = []
        if path.is_file():
            text = path.read_text(encoding="utf-8-sig")
            root = ET.fromstring(text)
            lines = text.splitlines()
            for ent in root.iter():
                if not ent.tag.endswith("EntityType") or ent.get("Name") != resource:
                    continue
                for ann in ent:
                    term = ann.get("Term", "")
                    if term not in ("Redfish.Uris", "Redfish.DeprecatedUris", "Resource.Uris"):
                        continue
                    for s in ann.iter():
                        if s.tag.endswith("String") and s.text:
                            pat = s.text.strip()
                            ln = next((i + 1 for i, line in enumerate(lines) if f">{pat}<" in line), 1)
                            out.append(UriPattern(pat, f"{display(path)}#L{ln}", term.endswith("DeprecatedUris")))
        self._uris[resource] = tuple(out)
        return self._uris[resource]

    @cached_property
    def uri_owner(self) -> dict[str, str]:
        owners: dict[str, str] = {}
        for p in sorted(self.csdl_dir.glob("*_v*.xml")):
            name = p.stem.rsplit("_v", 1)[0]
            for u in self.uris(name):
                owners.setdefault(u.pattern, name)
        return owners

    # Profile schemas -----------------------------------------------------
    @cached_property
    def profile_schemas(self) -> dict[tuple[int, int, int], ProfileSchema]:
        out = {}
        for p in sorted(self.profile_dir.glob("RedfishInteroperabilityProfile.v*.json")):
            m = PROFILE_SCHEMA.search(p.name)
            if not m:
                continue
            try:
                body = json.loads(p.read_text(encoding="utf-8-sig"))
            except json.JSONDecodeError:
                continue
            v = (int(m[1]), int(m[2]), int(m[3]))
            out[v] = ProfileSchema(v, p, body)
        if not out:
            raise FileNotFoundError(f"no RedfishInteroperabilityProfile schemas in {self.profile_dir}")
        return dict(sorted(out.items()))

    @property
    def latest_profile_schema(self) -> ProfileSchema:
        return self.profile_schemas[max(self.profile_schemas)]

    def profile_schema(self, declared: str) -> ProfileSchema | None:
        m = PROFILE_SCHEMA.search(declared or "")
        if not m:
            return None
        v = (int(m[1]), int(m[2]), int(m[3]))
        if v in self.profile_schemas:
            return self.profile_schemas[v]
        # An unreadable schema file is represented by the next errata of the same minor version.
        if (self.profile_dir / "RedfishInteroperabilityProfile.v{}_{}_{}.json".format(*v)).is_file():
            same = [s for k, s in self.profile_schemas.items() if k[:2] == v[:2]]
            return next((s for s in same if s.version > v), same[-1] if same else None)
        return None

    def errata(self, schema: ProfileSchema) -> list[ProfileSchema]:
        return [s for k, s in self.profile_schemas.items() if k[:2] == schema.version[:2] and k >= schema.version]
