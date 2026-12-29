"""Lint rules. Each rule maps a parsed profile to diagnostics."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass

from redfish_profile_lint.models import Diagnostic, RuleId
from redfish_profile_lint.profile import Profile
from redfish_profile_lint.rules import document, logic, schema, uri


@dataclass(frozen=True)
class Rule:
    id: RuleId
    description: str
    check: Callable[[Profile], Iterable[Diagnostic]] | None = None


RULES: tuple[Rule, ...] = (
    Rule(RuleId.JSON_SYNTAX_ERROR, "The profile file is not valid JSON."),
    Rule(RuleId.METADATA_MISMATCH, "The file name disagrees with ProfileName or ProfileVersion, or the version is "
         "malformed.", document.metadata_mismatch),
    Rule(RuleId.STALE_SCHEMA_DEFINITION, "The profile uses features absent from its declared SchemaDefinition.",
         document.stale_schema_definition),
    Rule(RuleId.UNKNOWN_SCHEMA_OR_PROPERTY, "A resource, property, action or parameter is not defined by any "
         "Redfish schema version.", schema.unknown_schema_or_property),
    Rule(RuleId.WRITE_ON_READONLY_PROPERTY, "A write requirement is placed on a read-only property.",
         schema.write_on_readonly_property),
    Rule(RuleId.INVALID_ENUM_OR_COMPARE_VALUE, "A value is not a member of the property's enumeration.",
         schema.invalid_enum_or_compare_value),
    Rule(RuleId.INVALID_ACTION_PARAMETER_KEYWORD, "An action parameter uses a property-level keyword.",
         document.invalid_action_parameter_keyword),
    Rule(RuleId.INVALID_PROFILE_STRUCTURE, "The profile violates the RedfishInteroperabilityProfile schema.",
         document.invalid_profile_structure),
    Rule(RuleId.URI_PATTERN_DEFECT, "A URI pattern is malformed, unmatched or used without Redfish 1.6.",
         uri.uri_pattern_defect),
    Rule(RuleId.UNSCOPED_RESOURCE_OVERREACH, "A device-specific profile mandates a generic resource without scope.",
         logic.unscoped_resource_overreach),
    Rule(RuleId.REPLACES_PROPERTY_MANDATORY_TRAP, "The resource behind an either-or replacement link defaults to "
         "Mandatory.", logic.replaces_property_mandatory_trap),
    Rule(RuleId.RESOURCE_LINK_LEVEL_CONFLICT, "A mandatory link or child resource depends on a recommended "
         "resource.", logic.resource_link_level_conflict),
)
