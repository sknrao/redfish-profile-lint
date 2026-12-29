"""Discover profiles and run the lint rules."""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Callable
from pathlib import Path

from redfish_profile_lint.jsonloc import Locator, strict_loads
from redfish_profile_lint.models import Diagnostic, LintReport, Maturity, ProfileSummary, RuleId, Severity
from redfish_profile_lint.profile import Profile, as_dict, filename_parts, version_of
from redfish_profile_lint.rules import RULES
from redfish_profile_lint.schemas import SchemaIndex, display

PROFILE_MARKER = re.compile(r'"(?:SchemaDefinition|ProfileName|ProfileVersion)"\s*:')
RFC8259 = "https://www.rfc-editor.org/rfc/rfc8259"


def _is_profile(data) -> bool:
    return isinstance(data, dict) and (
        "SchemaDefinition" in data or "ProfileName" in data or ("ProfileVersion" in data and "Resources" in data))


def _candidates(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    return sorted((p for p in target.rglob("*.json") if ".git" not in p.parts and p.is_file()),
                  key=lambda p: p.relative_to(target).as_posix())


def _maturity(path: Path, root: Path) -> Maturity:
    return Maturity.APPROVED if path.parent.resolve() == root.resolve() else Maturity.WORKING


def _root_for(target: Path) -> Path:
    if target.is_dir():
        return target
    for parent in target.resolve().parents:
        if (parent / ".git").exists():
            return parent
    return target.parent


def _syntax(path: Path, maturity: Maturity, text: str, err: Exception) -> list[Diagnostic]:
    fp = display(path)
    lines = text.splitlines() or [""]

    def make(ptr: str, line: int, value, msg: str, fix: str) -> Diagnostic:
        return Diagnostic(rule_id=RuleId.JSON_SYNTAX_ERROR, severity=Severity.ERROR, file_path=fp,
                          maturity=maturity, json_pointer=ptr, line_number=line, offending_value=value,
                          schema_evidence_path=RFC8259, message=msg, remediation=fix)

    if isinstance(err, json.JSONDecodeError):
        snippet = lines[err.lineno - 1].strip() if err.lineno <= len(lines) else ""
        return [make("", err.lineno, snippet, f"Invalid JSON at column {err.colno}: {err.msg}.",
                     "Correct the JSON syntax at this location.")]
    try:
        dups = Locator(text).duplicates
    except (ValueError, IndexError):
        dups = []
    if dups:
        return [make(ptr, line, ptr.rsplit("/", 1)[-1], f"Duplicate JSON key at {ptr}.",
                     "Keep a single occurrence of this key.") for ptr, line in dups]
    return [make("", 1, str(err), f"Invalid JSON: {err}.", "Correct the JSON syntax.")]


def _link_required(profiles: list[Profile]) -> None:
    by_stem: dict[str, list[Profile]] = {}
    for p in profiles:
        by_stem.setdefault(p.stem, []).append(p)
        name = p.data.get("ProfileName")
        if isinstance(name, str) and name != p.stem:
            by_stem.setdefault(name, []).append(p)
    for p in profiles:
        for name, body in as_dict(p.data.get("RequiredProfiles")).items():
            cands = [c for c in by_stem.get(name, []) if c is not p]
            if not cands:
                continue
            want = version_of(as_dict(body).get("MinVersion")) or (0, 0, 0)

            def ver(c: Profile):
                return version_of(c.data.get("ProfileVersion")) or version_of(filename_parts(c.path)[1]) or (0, 0, 0)

            pool = [c for c in cands if ver(c) >= want] or cands
            p.required.append(min(pool, key=lambda c: (c.maturity != Maturity.APPROVED,
                                                       tuple(-x for x in ver(c)), c.file_path)))


def _discover(targets: list[Path], exclude: Callable[[Path], bool] | None) -> list[tuple[Path, Path]]:
    seen: set[Path] = set()
    out = []
    for target in targets:
        root = _root_for(target)
        for path in _candidates(target):
            key = path.resolve()
            if key in seen or (exclude and exclude(path)):
                continue
            seen.add(key)
            out.append((path, root))
    return out


def lint(target: Path | list[Path], schemas: SchemaIndex, rules: set[RuleId] | None = None,
         maturity: Maturity | None = None, exclude: Callable[[Path], bool] | None = None) -> LintReport:
    targets = [Path(t) for t in target] if isinstance(target, (list, tuple)) else [Path(target)]
    active = [r for r in RULES if rules is None or r.id in rules]
    enabled = {r.id for r in active}
    diagnostics: list[Diagnostic] = []
    profiles: list[Profile] = []
    broken: list[tuple[str, Maturity]] = []

    for path, root in _discover(targets, exclude):
        raw = path.read_bytes()
        mat = maturity or _maturity(path, root)
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError as e:
            text = raw.decode("utf-8", "replace")
            if PROFILE_MARKER.search(text):
                broken.append((display(path), mat))
                if RuleId.JSON_SYNTAX_ERROR in enabled:
                    diagnostics += _syntax(path, mat, text, e)
            continue
        try:
            data = strict_loads(text)
        except ValueError as e:
            if PROFILE_MARKER.search(text):
                broken.append((display(path), mat))
                if RuleId.JSON_SYNTAX_ERROR in enabled:
                    diagnostics += _syntax(path, mat, text, e)
            continue
        if _is_profile(data):
            profiles.append(Profile(path, display(path), mat, data, Locator(text), schemas))

    files = [t for t in targets if t.is_file()]
    if files and any(p.data.get("RequiredProfiles") for p in profiles):
        others = []
        loaded = {p.path.resolve() for p in profiles}
        for root in dict.fromkeys(_root_for(t).resolve() for t in files):
            for path in _candidates(root):
                if path.resolve() in loaded:
                    continue
                loaded.add(path.resolve())
                try:
                    text = path.read_bytes().decode("utf-8-sig")
                    data = strict_loads(text)
                except ValueError:
                    continue
                if _is_profile(data):
                    others.append(Profile(path, display(path), _maturity(path, root), data, Locator(text), schemas))
        _link_required([*profiles, *others])
    else:
        _link_required(profiles)
    for p in profiles:
        for rule in active:
            if rule.check:
                diagnostics.extend(rule.check(p))

    order = {r.id: i for i, r in enumerate(RULES)}
    diagnostics.sort(key=lambda d: (d.file_path, d.line_number, d.json_pointer, order[d.rule_id], d.message))
    counts = Counter(d.file_path for d in diagnostics)

    def text_of(v):
        return v if isinstance(v, str) else None

    summaries = [ProfileSummary(file_path=p.file_path, maturity=p.maturity,
                                profile_name=text_of(p.data.get("ProfileName")),
                                profile_version=text_of(p.data.get("ProfileVersion")),
                                schema_definition=text_of(p.data.get("SchemaDefinition")),
                                diagnostic_count=counts[p.file_path]) for p in profiles]
    summaries += [ProfileSummary(file_path=f, maturity=m, diagnostic_count=counts[f]) for f, m in broken]
    summaries.sort(key=lambda s: s.file_path)
    return LintReport(target=", ".join(display(t) for t in targets), reference=display(schemas.root), profiles=tuple(summaries),
                      diagnostics=tuple(diagnostics))
