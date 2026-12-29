"""Project configuration, suppressions and baselines."""

from __future__ import annotations

import hashlib
import json
import os
import re
import tomllib
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from redfish_profile_lint.models import Diagnostic, LintReport, RuleId, Suppressed

CONFIG_NAME = ".redfish-profile-lint.toml"
FAIL_LEVELS = ("never", "info", "warning", "error")
CONFIG_KEYS = {"redfish", "baseline", "fail_on", "exclude", "disable", "suppress"}
SUPPRESS_KEYS = {"rule", "file", "pointer", "reason"}


class ConfigError(ValueError):
    pass


def _glob(pattern: str) -> re.Pattern:
    """Translate a path glob: `*` stays within a segment and `**` crosses segments."""
    out, i = [], 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("".join(out))


def relative(path: Path | str, base: Path) -> str:
    return Path(os.path.relpath(Path(path).resolve(), base.resolve())).as_posix()


@dataclass(frozen=True)
class Suppression:
    rule: RuleId
    reason: str
    file: re.Pattern | None = None
    pointer: str | None = None

    def matches(self, d: Diagnostic, rel: str) -> bool:
        if d.rule_id != self.rule:
            return False
        if self.file is not None and not self.file.fullmatch(rel):
            return False
        if self.pointer is not None:
            return d.json_pointer == self.pointer or d.json_pointer.startswith(self.pointer.rstrip("/") + "/")
        return True


@dataclass
class Config:
    base: Path
    redfish: Path | None = None
    baseline: Path | None = None
    fail_on: str | None = None
    exclude: list[re.Pattern] = field(default_factory=list)
    disable: set[RuleId] = field(default_factory=set)
    suppress: list[Suppression] = field(default_factory=list)

    def excluded(self, path: Path) -> bool:
        rel = relative(path, self.base)
        return any(p.fullmatch(rel) for p in self.exclude)


def _rule(value, where: str) -> RuleId:
    try:
        return RuleId(value)
    except ValueError:
        raise ConfigError(f"{where}: unknown rule {value!r}") from None


def _strings(data: dict, key: str) -> list[str]:
    value = data.get(key, [])
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ConfigError(f"{key} must be a list of strings")
    return value


def _string(data: dict, key: str, where: str = "") -> str | None:
    value = data.get(key)
    if value is not None and not isinstance(value, str):
        raise ConfigError(f"{where}{key} must be a string")
    return value


def load_config(path: Path) -> Config:
    path = Path(path)
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as e:
        raise ConfigError(f"cannot read {path}: {e}") from None
    unknown = sorted(set(data) - CONFIG_KEYS)
    if unknown:
        raise ConfigError(f"{path}: unknown setting {', '.join(unknown)}")
    base = path.resolve().parent
    cfg = Config(base=base)
    if (v := _string(data, "redfish")) is not None:
        cfg.redfish = base / v
    if (v := _string(data, "baseline")) is not None:
        cfg.baseline = base / v
    cfg.fail_on = _string(data, "fail_on")
    if cfg.fail_on is not None and cfg.fail_on not in FAIL_LEVELS:
        raise ConfigError(f"fail_on must be one of {', '.join(FAIL_LEVELS)}")
    cfg.exclude = [_glob(p) for p in _strings(data, "exclude")]
    cfg.disable = {_rule(r, "disable") for r in _strings(data, "disable")}
    entries = data.get("suppress", [])
    if not isinstance(entries, list):
        raise ConfigError("suppress must be an array of tables ([[suppress]])")
    for i, entry in enumerate(entries, 1):
        where = f"suppress #{i}"
        if not isinstance(entry, dict):
            raise ConfigError(f"{where} must be a table")
        unknown = sorted(set(entry) - SUPPRESS_KEYS)
        if unknown:
            raise ConfigError(f"{where}: unknown setting {', '.join(unknown)}")
        reason = (_string(entry, "reason", f"{where}: ") or "").strip()
        if not reason:
            raise ConfigError(f"{where}: a reason is required")
        file = _string(entry, "file", f"{where}: ")
        pointer = _string(entry, "pointer", f"{where}: ")
        if pointer is not None and pointer and not pointer.startswith("/"):
            raise ConfigError(f"{where}: pointer must be a JSON Pointer starting with /")
        cfg.suppress.append(Suppression(_rule(entry.get("rule"), where), reason,
                                        _glob(file) if file is not None else None, pointer))
    return cfg


def baseline_key(d: Diagnostic, base: Path) -> str:
    parts = (d.rule_id.value, d.severity.value, relative(d.file_path, base), d.json_pointer,
             json.dumps(d.offending_value, sort_keys=True))
    return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()


def write_baseline(report: LintReport, path: Path) -> int:
    path = Path(path)
    base = path.resolve().parent
    entries = sorted(({"key": baseline_key(d, base), "rule_id": d.rule_id.value, "severity": d.severity.value,
                       "file": relative(d.file_path, base), "json_pointer": d.json_pointer}
                      for d in report.diagnostics),
                     key=lambda e: (e["file"], e["json_pointer"], e["rule_id"], e["key"]))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"version": 1, "diagnostics": entries}, indent=2) + "\n", encoding="utf-8")
    return len(entries)


def load_baseline(path: Path) -> Counter:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if data.get("version") != 1:
            raise ValueError("unsupported version")
        return Counter(e["key"] for e in data["diagnostics"])
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        raise ConfigError(f"cannot read baseline {path}: {e}") from None


def apply(report: LintReport, cfg: Config | None = None, baseline: Path | None = None) -> tuple[LintReport, int]:
    """Move suppressed and baselined diagnostics aside. Returns the report and the count of stale baseline entries."""
    remaining = load_baseline(baseline) if baseline else Counter()
    bbase = Path(baseline).resolve().parent if baseline else None
    kept: list[Diagnostic] = []
    hidden: list[Suppressed] = []
    for d in report.diagnostics:
        if cfg is not None and cfg.suppress:
            rel = relative(d.file_path, cfg.base)
            hit = next((s for s in cfg.suppress if s.matches(d, rel)), None)
            if hit:
                hidden.append(Suppressed(diagnostic=d, source="config", reason=hit.reason))
                continue
        if bbase is not None:
            key = baseline_key(d, bbase)
            if remaining[key] > 0:
                remaining[key] -= 1
                hidden.append(Suppressed(diagnostic=d, source="baseline", reason="Recorded in the baseline."))
                continue
        kept.append(d)
    counts = Counter(d.file_path for d in kept)
    profiles = tuple(p.model_copy(update={"diagnostic_count": counts[p.file_path]}) for p in report.profiles)
    return (report.model_copy(update={"profiles": profiles, "diagnostics": tuple(kept),
                                      "suppressed": tuple(hidden)}), sum(remaining.values()))
