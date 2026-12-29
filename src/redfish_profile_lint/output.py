"""JSON, Markdown and SARIF renderings of a lint report."""

from __future__ import annotations

import hashlib
import json
from collections import Counter, defaultdict
from urllib.parse import quote

from redfish_profile_lint import __version__

from redfish_profile_lint.models import Diagnostic, LintReport, Severity
from redfish_profile_lint.rules import RULES

SARIF_LEVEL = {Severity.ERROR: "error", Severity.WARNING: "warning", Severity.INFO: "note"}


def value_text(v, limit: int = 120) -> str:
    s = v if isinstance(v, str) else json.dumps(v, ensure_ascii=True)
    s = s.encode("ascii", "backslashreplace").decode() if any(ord(c) > 126 or ord(c) < 32 for c in s) else s
    return s if len(s) <= limit else s[:limit - 1] + "…"


def cell(v) -> str:
    return str(v).replace("|", "\\|").replace("\n", " ")


def to_json(report: LintReport) -> str:
    data = report.model_dump(mode="json")
    if not report.suppressed:
        del data["suppressed"]
    data["summary"] = {
        "profiles": len(report.profiles),
        "diagnostics": len(report.diagnostics),
        "by_rule": {r.id.value: sum(d.rule_id == r.id for d in report.diagnostics) for r in RULES},
        "by_severity": {s.value: sum(d.severity == s for d in report.diagnostics) for s in Severity},
        "by_maturity": dict(sorted(Counter(d.maturity.value for d in report.diagnostics).items())),
    }
    if report.suppressed:
        data["summary"]["suppressed"] = len(report.suppressed)
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def to_markdown(report: LintReport) -> str:
    ds = report.diagnostics
    L = ["# Profile lint results", "",
         f"Scanned {len(report.profiles)} profiles under `{report.target}` and found {len(ds)} diagnostics.", "",
         *([f"{len(report.suppressed)} further diagnostics were suppressed or baselined.", ""]
           if report.suppressed else []),
         "| Rule | Approved | Working | Total |", "|---|---|---|---|"]
    for r in RULES:
        hits = [d for d in ds if d.rule_id == r.id]
        a = sum(d.maturity == "approved" for d in hits)
        L.append(f"| {r.id.value} | {a} | {len(hits) - a} | {len(hits)} |")
    by_file: dict[str, list[Diagnostic]] = defaultdict(list)
    for d in ds:
        by_file[d.file_path].append(d)
    for f in sorted(by_file):
        hits = by_file[f]
        L += ["", f"## `{f}` ({hits[0].maturity.value})", "",
              "| Line | Severity | Rule | JSON Pointer | Value | Finding | Remediation | Evidence |",
              "|---|---|---|---|---|---|---|---|"]
        for d in hits:
            L.append("| " + " | ".join(cell(x) for x in (
                d.line_number, d.severity.value, d.rule_id.value, f"`{d.json_pointer or '/'}`",
                f"`{value_text(d.offending_value)}`", d.message, d.remediation,
                f"`{d.schema_evidence_path}`")) + " |")
    if report.suppressed:
        L += ["", "## Suppressed", "", "| File | Line | Rule | JSON Pointer | Source | Reason |",
              "|---|---|---|---|---|---|"]
        for s in report.suppressed:
            d = s.diagnostic
            L.append("| " + " | ".join(cell(x) for x in (
                f"`{d.file_path}`", d.line_number, d.rule_id.value, f"`{d.json_pointer or '/'}`", s.source,
                s.reason)) + " |")
    return "\n".join(L) + "\n"


def _fingerprint(d: Diagnostic) -> str:
    key = "\x1f".join((d.rule_id.value, d.file_path, d.json_pointer, json.dumps(d.offending_value, sort_keys=True)))
    return hashlib.sha256(key.encode()).hexdigest()


def to_sarif(report: LintReport) -> str:
    index = {r.id: i for i, r in enumerate(RULES)}
    results = []
    for d in report.diagnostics:
        results.append({
            "ruleId": d.rule_id.value,
            "ruleIndex": index[d.rule_id],
            "level": SARIF_LEVEL[d.severity],
            "message": {"text": f"{d.message} {d.remediation}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": quote(d.file_path, safe="/"), "uriBaseId": "%SRCROOT%"},
                    "region": {"startLine": max(1, d.line_number)},
                },
                "logicalLocations": [{"fullyQualifiedName": d.json_pointer or "/", "kind": "member"}],
            }],
            "partialFingerprints": {"redfishProfileLint/v1": _fingerprint(d)},
            "properties": {
                "maturity": d.maturity.value,
                "json_pointer": d.json_pointer,
                "offending_value": d.offending_value,
                "schema_evidence_path": d.schema_evidence_path,
                "remediation": d.remediation,
            },
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "redfish-profile-lint",
                "version": __version__,
                "rules": [{"id": r.id.value, "name": r.id.value, "shortDescription": {"text": r.description}}
                          for r in RULES],
            }},
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False) + "\n"


def _gh(value: str, prop: bool = False) -> str:
    value = value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return value.replace(":", "%3A").replace(",", "%2C") if prop else value


def to_github(report: LintReport) -> str:
    """GitHub Actions workflow commands that annotate the offending lines."""
    kind = {Severity.ERROR: "error", Severity.WARNING: "warning", Severity.INFO: "notice"}
    L = [f"::{kind[d.severity]} file={_gh(d.file_path, True)},line={max(1, d.line_number)},"
         f"title={_gh(d.rule_id.value, True)}::{_gh(f'{d.message} {d.remediation}')}" for d in report.diagnostics]
    L.append(f"{len(report.profiles)} profiles, {len(report.diagnostics)} diagnostics, "
             f"{len(report.suppressed)} suppressed or baselined.")
    return "\n".join(L) + "\n"


RENDERERS = {"json": to_json, "markdown": to_markdown, "sarif": to_sarif, "github": to_github}
