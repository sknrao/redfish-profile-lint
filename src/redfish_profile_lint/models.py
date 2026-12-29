"""Records produced by the profile linter."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict


class Severity(StrEnum):
    ERROR = "error"
    WARNING = "warning"
    INFO = "info"


class Maturity(StrEnum):
    APPROVED = "approved"
    WORKING = "working"


class RuleId(StrEnum):
    JSON_SYNTAX_ERROR = "JSON_SYNTAX_ERROR"
    METADATA_MISMATCH = "METADATA_MISMATCH"
    STALE_SCHEMA_DEFINITION = "STALE_SCHEMA_DEFINITION"
    UNKNOWN_SCHEMA_OR_PROPERTY = "UNKNOWN_SCHEMA_OR_PROPERTY"
    WRITE_ON_READONLY_PROPERTY = "WRITE_ON_READONLY_PROPERTY"
    INVALID_ENUM_OR_COMPARE_VALUE = "INVALID_ENUM_OR_COMPARE_VALUE"
    INVALID_ACTION_PARAMETER_KEYWORD = "INVALID_ACTION_PARAMETER_KEYWORD"
    INVALID_PROFILE_STRUCTURE = "INVALID_PROFILE_STRUCTURE"
    URI_PATTERN_DEFECT = "URI_PATTERN_DEFECT"
    UNSCOPED_RESOURCE_OVERREACH = "UNSCOPED_RESOURCE_OVERREACH"
    REPLACES_PROPERTY_MANDATORY_TRAP = "REPLACES_PROPERTY_MANDATORY_TRAP"
    RESOURCE_LINK_LEVEL_CONFLICT = "RESOURCE_LINK_LEVEL_CONFLICT"


class Diagnostic(BaseModel):
    model_config = ConfigDict(frozen=True)

    rule_id: RuleId
    severity: Severity
    file_path: str
    maturity: Maturity
    json_pointer: str
    line_number: int
    offending_value: Any
    schema_evidence_path: str
    message: str
    remediation: str


class ProfileSummary(BaseModel):
    model_config = ConfigDict(frozen=True)

    file_path: str
    maturity: Maturity
    profile_name: str | None = None
    profile_version: str | None = None
    schema_definition: str | None = None
    diagnostic_count: int = 0


class Suppressed(BaseModel):
    model_config = ConfigDict(frozen=True)

    diagnostic: Diagnostic
    source: str  # "config" or "baseline"
    reason: str


class LintReport(BaseModel):
    model_config = ConfigDict(frozen=True)

    tool: str = "redfish-profile-lint"
    target: str
    reference: str
    profiles: tuple[ProfileSummary, ...]
    diagnostics: tuple[Diagnostic, ...]
    suppressed: tuple[Suppressed, ...] = ()
