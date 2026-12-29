import json

import pytest

from fixtures import chassis, profile
from redfish_profile_lint.cli import main
from redfish_profile_lint.engine import lint
from redfish_profile_lint.jsonloc import Locator
from redfish_profile_lint.models import Maturity, RuleId, Severity
from redfish_profile_lint.output import to_json, to_markdown, to_sarif
from redfish_profile_lint.rules import RULES


def test_clean_profile_has_no_diagnostics(run):
    data = profile({
        "Chassis": {"URIs": ["/redfish/v1/Chassis/{ChassisId}"],
                    "PropertyRequirements": {"AssetTag": {"WriteRequirement": "Mandatory"},
                                             "ChassisType": {"Values": ["Sled"]}},
                    "ActionRequirements": {"Reset": {"Parameters": {"ResetType": {"ParameterValues": ["On"]}}}}}})
    assert run.report(data).diagnostics == ()


def test_every_rule_is_registered():
    assert [r.id for r in RULES] == list(RuleId)


def test_diagnostic_fields(run):
    d = run(profile(chassis(Assettag={})), RuleId.UNKNOWN_SCHEMA_OR_PROPERTY)[0]
    assert set(d.model_dump()) >= {"rule_id", "severity", "file_path", "maturity", "json_pointer", "line_number",
                                   "offending_value", "schema_evidence_path", "remediation"}
    assert d.maturity == Maturity.APPROVED and d.severity == Severity.ERROR
    assert d.json_pointer == "/Resources/Chassis/PropertyRequirements/Assettag"
    text = (run.root / "Sample.v1_0_0.json").read_text().splitlines()
    assert '"Assettag"' in text[d.line_number - 1]
    assert d.offending_value == "Assettag" and d.remediation == "Rename Assettag to AssetTag."
    assert d.schema_evidence_path.endswith("Chassis.v1_1_0.json#/definitions/Chassis")


# 1 JSON_SYNTAX_ERROR
def test_json_syntax_error(run):
    [d] = run('{\n  "ProfileName": "Sample",\n  "Resources": {\n  {\n}', RuleId.JSON_SYNTAX_ERROR)
    assert d.line_number == 4 and d.offending_value == "{" and d.severity == Severity.ERROR


@pytest.mark.parametrize("text", ['{"ProfileName": "A", "ProfileName": "B"}', '{"ProfileName": "A", "x": NaN}'])
def test_json_syntax_strictness(run, text):
    assert len(run(text, RuleId.JSON_SYNTAX_ERROR)) == 1


def test_json_syntax_valid_and_non_profiles(run):
    run.write("config.json", {"outfile": "x.md"})
    run.write("broken-other.json", "{nope")
    report = run.report(profile(), rule=RuleId.JSON_SYNTAX_ERROR)
    assert report.diagnostics == () and len(report.profiles) == 1


# 2 METADATA_MISMATCH
@pytest.mark.parametrize("name,version,rel,pointer", [
    ("Sample Profile", "1.0.0", "Sample.v1_0_0.json", "/ProfileName"),
    ("Sample", "1,0,0", "Sample.v1_0_0.json", "/ProfileVersion"),
    ("Sample", "1.0.1", "Sample.v1_0_2.json", "/ProfileVersion"),
    ("Sample", "1.0.0", "Sample.json", "/ProfileVersion"),
])
def test_metadata_mismatch(run, name, version, rel, pointer):
    [d] = run(profile(name=name, version=version), RuleId.METADATA_MISMATCH, rel)
    assert d.json_pointer == pointer


def test_metadata_missing(run):
    data = profile()
    del data["ProfileName"], data["ProfileVersion"]
    assert len(run(data, RuleId.METADATA_MISMATCH)) == 2


def test_metadata_matches(run):
    assert run(profile(name="OCP_Base", version="2.1.3"), RuleId.METADATA_MISMATCH, "OCP_Base.v2_1_3.json") == []


# 3 STALE_SCHEMA_DEFINITION
def test_stale_schema_definition(run):
    data = profile({"Chassis": {"UseCases": [{"UseCaseTitle": "A", "PropertyRequirements": {
        "AssetTag": {"WriteRequirement": "Supported"}}}]}}, SchemaDefinition="RedfishInteroperabilityProfile.v1_0_0")
    found = {d.offending_value for d in run(data, RuleId.STALE_SCHEMA_DEFINITION)}
    assert found == {"UseCases", "UseCaseTitle", "Supported"}


def test_unpublished_schema_definition(run):
    [d] = run(profile(SchemaDefinition="RedfishInteroperabilityProfile.v0_9_0"), RuleId.STALE_SCHEMA_DEFINITION)
    assert d.json_pointer == "/SchemaDefinition" and d.severity == Severity.ERROR


@pytest.mark.parametrize("declared", ["RedfishInteroperabilityProfile.v1_0_0",
                                      "./RedfishInteroperabilityProfile.v1_5_0.json"])
def test_current_schema_definition(run, declared):
    assert run(profile(SchemaDefinition=declared), RuleId.STALE_SCHEMA_DEFINITION) == []


# 4 UNKNOWN_SCHEMA_OR_PROPERTY
@pytest.mark.parametrize("resources,pointer", [
    ({"ChassisCollections": {}}, "/Resources/ChassisCollections"),
    ({"Power": {"PropertyRequirements": {"PowerConsumedWatts": {}}}},
     "/Resources/Power/PropertyRequirements/PowerConsumedWatts"),
    (chassis(Links={"PropertyRequirements": {"ManagerBy": {}}}),
     "/Resources/Chassis/PropertyRequirements/Links/PropertyRequirements/ManagerBy"),
    ({"Chassis": {"ActionRequirements": {"SimpleUpdate": {}}}}, "/Resources/Chassis/ActionRequirements/SimpleUpdate"),
    ({"Chassis": {"ActionRequirements": {"Reset": {"Parameters": {"Kind": {}}}}}},
     "/Resources/Chassis/ActionRequirements/Reset/Parameters/Kind"),
    (chassis(Id={"ConditionalRequirements": [{"CompareProperty": "Nope"}]}),
     "/Resources/Chassis/PropertyRequirements/Id/ConditionalRequirements/0/CompareProperty"),
    ({"Chassis": {"UseCases": [{"UseCaseKeyProperty": "Nope"}]}}, "/Resources/Chassis/UseCases/0/UseCaseKeyProperty"),
])
def test_unknown_schema_or_property(run, resources, pointer):
    [d] = run(profile(resources), RuleId.UNKNOWN_SCHEMA_OR_PROPERTY)
    assert d.json_pointer == pointer


def test_known_schema_and_properties(run):
    resources = {
        **chassis(Model={}, Links={"PropertyRequirements": {"ManagedBy": {}}},
                  Oem={"PropertyRequirements": {"Vendor": {}}}),
        "Power": {"PropertyRequirements": {"PowerControl": {"PropertyRequirements": {"PowerConsumedWatts": {}}}}},
        "ChassisCollection": {"PropertyRequirements": {"Members": {"MinCount": 1}}},
        "VendorThing": {"Repository": "https://example.com/schemas"},
    }
    resources["Chassis"]["PropertyRequirements"]["@Redfish.Settings"] = {
        "PropertyRequirements": {"SettingsObject": {"PropertyRequirements": {"@odata.id": {}}}}}
    assert run(profile(resources), RuleId.UNKNOWN_SCHEMA_OR_PROPERTY) == []


# 5 WRITE_ON_READONLY_PROPERTY
@pytest.mark.parametrize("level", ["Mandatory", "Recommended", "Supported"])
def test_write_on_readonly_property(run, level):
    [d] = run(profile(chassis(PowerSubsystem={"WriteRequirement": level})), RuleId.WRITE_ON_READONLY_PROPERTY)
    assert d.offending_value == level and d.schema_evidence_path.endswith("/PowerSubsystem/readonly")


def test_conditional_write_on_readonly_property(run):
    body = {"ConditionalRequirements": [{"WriteRequirement": "Mandatory"}]}
    [d] = run(profile(chassis(Id=body)), RuleId.WRITE_ON_READONLY_PROPERTY)
    assert d.json_pointer.endswith("/ConditionalRequirements/0/WriteRequirement")


def test_write_on_writable_property(run):
    resources = chassis(AssetTag={"WriteRequirement": "Mandatory"}, Changed={"WriteRequirement": "Mandatory"},
                        Id={"WriteRequirement": "None"})
    assert run(profile(resources), RuleId.WRITE_ON_READONLY_PROPERTY) == []


# 6 INVALID_ENUM_OR_COMPARE_VALUE
@pytest.mark.parametrize("resources,suffix", [
    (chassis(ChassisType={"Values": ["Rack", "Tray"]}), "/ChassisType/Values/1"),
    (chassis(Mode={"MinSupportValues": ["Tray"]}), "/Mode/MinSupportValues/0"),
    (chassis(Power={"ConditionalRequirements": [{"CompareProperty": "ChassisType", "CompareValues": ["Tray"]}]}),
     "/ConditionalRequirements/0/CompareValues/0"),
    (chassis(Links={"PropertyRequirements": {"ManagedBy": {"ConditionalRequirements": [
        {"CompareProperty": "/ChassisType", "CompareValues": ["Tray"]}]}}}), "/CompareValues/0"),
    (chassis(ChassisType={"ConditionalRequirements": [{"Values": ["Tray"]}]}), "/0/Values/0"),
    ({"Chassis": {"UseCases": [{"UseCaseKeyProperty": "ChassisType", "UseCaseKeyValues": ["Tray"]}]}},
     "/UseCaseKeyValues/0"),
    ({"Sensor": {"UseCases": [{"UseCaseType": "ChassisType", "UseCaseKeyValues": ["Tray"]}]}}, "/UseCaseKeyValues/0"),
    ({"Chassis": {"ActionRequirements": {"Reset": {"Parameters": {"ResetType": {"ParameterValues": ["Tray"]}}}}}},
     "/ParameterValues/0"),
])
def test_invalid_enum_or_compare_value(run, resources, suffix):
    [d] = run(profile(resources), RuleId.INVALID_ENUM_OR_COMPARE_VALUE)
    assert d.offending_value == "Tray" and d.json_pointer.endswith(suffix)


def test_valid_enum_values(run):
    resources = chassis(ChassisType={"Values": ["Rack", "Sled"]}, AssetTag={"Values": ["anything"]},
                        Mode={"Comparison": "Pattern", "Values": ["R.*"]})
    assert run(profile(resources), RuleId.INVALID_ENUM_OR_COMPARE_VALUE) == []


# 7 INVALID_ACTION_PARAMETER_KEYWORD
def action(param):
    return {"Chassis": {"ActionRequirements": {"Reset": {"Parameters": {"ResetType": param}}}}}


@pytest.mark.parametrize("key", ["MinSupportValues", "AllowableValues"])
def test_invalid_action_parameter_keyword(run, key):
    report = run.report(profile(action({key: ["On"]})))
    [d] = report.diagnostics
    assert d.rule_id == RuleId.INVALID_ACTION_PARAMETER_KEYWORD and d.json_pointer.endswith(f"/ResetType/{key}")


def test_valid_action_parameter_keywords(run):
    param = {"ReadRequirement": "Mandatory", "ParameterValues": ["On"], "RecommendedValues": ["ForceOff"]}
    assert run(profile(action(param)), RuleId.INVALID_ACTION_PARAMETER_KEYWORD) == []


# 8 INVALID_PROFILE_STRUCTURE
@pytest.mark.parametrize("resources,pointer", [
    (chassis(Id=[{"ReadRequirement": "Mandatory"}]), "/Resources/Chassis/PropertyRequirements/Id"),
    (chassis(Purpose="text"), "/Resources/Chassis/PropertyRequirements/Purpose"),
    (chassis(Id={"ReadRequirement": "Required"}), "/Resources/Chassis/PropertyRequirements/Id/ReadRequirement"),
    (chassis(Id={"MinCount": "1"}), "/Resources/Chassis/PropertyRequirements/Id/MinCount"),
    (chassis(Id={"Priority": 0}), "/Resources/Chassis/PropertyRequirements/Id/Priority"),
    (chassis(Id={"Bogus": 1}), "/Resources/Chassis/PropertyRequirements/Id/Bogus"),
    ({"Chassis": {"UseCases": [], "ReadRequirement": "Mandatory"}}, "/Resources/Chassis/ReadRequirement"),
])
def test_invalid_profile_structure(run, resources, pointer):
    [d] = run(profile(resources), RuleId.INVALID_PROFILE_STRUCTURE)
    assert d.json_pointer == pointer


def test_valid_profile_structure(run):
    resources = {"Chassis": {"UseCases": [{"UseCaseTitle": "A", "PropertyRequirements": {"Id": {"Priority": 1}}}]},
                 "Power": {"MinVersion": "1.0", "PropertyRequirements": {"PowerControl": {"MinCount": 1}}}}
    assert run(profile(resources), RuleId.INVALID_PROFILE_STRUCTURE) == []


# 9 URI_PATTERN_DEFECT
def uris(*u, resource="Chassis"):
    return {resource: {"URIs": list(u)}}


@pytest.mark.parametrize("resources,severity,text", [
    (uris("/\u200bredfish/v1/Chassis/{ChassisId}"), Severity.ERROR, "U+200B"),
    (uris("/redfish/v1/Chassis/{ChassisId}/Ports/{ChassisId}", resource="Port"), Severity.ERROR, "reuses"),
    (uris("/redfish/v1/Racks/{ChassisId}"), Severity.ERROR, "does not match"),
    (uris("/redfish/v1/Chassis/{Id}"), Severity.WARNING, "placeholder names"),
])
def test_uri_pattern_defect(run, resources, severity, text):
    [d] = run(profile(resources), RuleId.URI_PATTERN_DEFECT)
    assert d.severity == severity and text in d.message


def test_uri_requires_protocol_1_6(run):
    [d] = run(profile(uris("/redfish/v1/Chassis/{ChassisId}"), Protocol={"MinVersion": "1.0"}),
              RuleId.URI_PATTERN_DEFECT)
    assert "1.6" in d.message


def test_uri_protocol_inherited_from_required_profile(run):
    run.write("Base.v1_0_0.json", profile(name="Base"))
    data = profile(uris("/redfish/v1/Chassis/{ChassisId}"), RequiredProfiles={"Base": {"MinVersion": "1.0.0"}})
    del data["Protocol"]
    assert run(data, RuleId.URI_PATTERN_DEFECT) == []


def test_valid_uri_patterns(run):
    assert run(profile(uris("/redfish/v1/Chassis/{ChassisId}")), RuleId.URI_PATTERN_DEFECT) == []


# 10 UNSCOPED_RESOURCE_OVERREACH
@pytest.mark.parametrize("name", ["OCP_NIC", "OCPLiquidCooling", "OCPSustainability"])
def test_unscoped_resource_overreach(run, name):
    [d] = run(profile({"Sensor": {"PropertyRequirements": {"Reading": {}}}}, name=name),
              RuleId.UNSCOPED_RESOURCE_OVERREACH, f"{name}.v1_0_0.json")
    assert d.json_pointer == "/Resources/Sensor" and d.offending_value == "Mandatory (default)"


@pytest.mark.parametrize("body", [
    {"URIs": ["/redfish/v1/Chassis/{ChassisId}/Sensors/{SensorId}"]},
    {"UseCases": [{"UseCaseTitle": "A"}]},
    {"ConditionalRequirements": [{"SubordinateToResource": ["Chassis"]}]},
    {"ReadRequirement": "Recommended"},
])
def test_scoped_resource(run, body):
    assert run(profile({"Sensor": body}, name="OCP_NIC"), RuleId.UNSCOPED_RESOURCE_OVERREACH,
               "OCP_NIC.v1_0_0.json") == []


def test_generic_profile_is_not_overreach(run):
    assert run(profile({"Sensor": {}}), RuleId.UNSCOPED_RESOURCE_OVERREACH) == []


# 11 REPLACES_PROPERTY_MANDATORY_TRAP
def replacement(target):
    return {**chassis(Power={"ReplacedByProperty": "PowerSubsystem"},
                      PowerSubsystem={"ReplacesProperty": "Power"}), "PowerSubsystem": target}


def test_replaces_property_mandatory_trap(run):
    [d] = run(profile(replacement({"PropertyRequirements": {"Id": {}}})), RuleId.REPLACES_PROPERTY_MANDATORY_TRAP)
    assert d.json_pointer == "/Resources/Chassis/PropertyRequirements/PowerSubsystem/ReplacesProperty"


def test_replaced_by_property_only(run):
    resources = {**chassis(Power={"ReplacedByProperty": "PowerSubsystem"}), "PowerSubsystem": {}}
    [d] = run(profile(resources), RuleId.REPLACES_PROPERTY_MANDATORY_TRAP)
    assert d.json_pointer.endswith("/Power/ReplacedByProperty")


def test_replacement_with_explicit_level(run):
    assert run(profile(replacement({"ReadRequirement": "IfImplemented"})),
               RuleId.REPLACES_PROPERTY_MANDATORY_TRAP) == []


# 12 RESOURCE_LINK_LEVEL_CONFLICT
def test_resource_link_level_conflict(run):
    resources = {"ServiceRoot": {"PropertyRequirements": {"UpdateService": {}}},
                 "UpdateService": {"ReadRequirement": "Recommended"},
                 "SoftwareInventory": {"PropertyRequirements": {"Version": {}}}}
    found = {d.json_pointer for d in run(profile(resources), RuleId.RESOURCE_LINK_LEVEL_CONFLICT)}
    assert found == {"/Resources/ServiceRoot/PropertyRequirements/UpdateService", "/Resources/SoftwareInventory"}


def test_collection_link_level_conflict(run):
    resources = {"ServiceRoot": {"PropertyRequirements": {"Chassis": {}}},
                 "Chassis": {"ReadRequirement": "Recommended"}}
    [d] = run(profile(resources), RuleId.RESOURCE_LINK_LEVEL_CONFLICT)
    assert d.json_pointer == "/Resources/ServiceRoot/PropertyRequirements/Chassis"


@pytest.mark.parametrize("root,target", [
    ({"PropertyRequirements": {"UpdateService": {"ReadRequirement": "Recommended"}}}, "Recommended"),
    ({"PropertyRequirements": {"UpdateService": {}}}, "Mandatory"),
    ({"ReadRequirement": "Recommended", "PropertyRequirements": {"UpdateService": {}}}, "Recommended"),
])
def test_consistent_link_levels(run, root, target):
    resources = {"ServiceRoot": root, "UpdateService": {"ReadRequirement": target}}
    assert run(profile(resources), RuleId.RESOURCE_LINK_LEVEL_CONFLICT) == []


# Engine, output and CLI
def test_maturity_and_determinism(run):
    run.write("sub/Other.v1_0_0.json", profile(chassis(Assettag={}), name="Other"))
    a = run.report(profile(chassis(Assettag={})))
    b = lint(run.root, run.schemas)
    assert to_json(a) == to_json(b)
    assert [d.maturity for d in a.diagnostics] == [Maturity.APPROVED, Maturity.WORKING]


def test_locator_handles_escapes_and_crlf():
    loc = Locator('{\r\n "a/b": [\r\n  1,\r\n  {"c~": null}\r\n ]\r\n}')
    assert loc.line("/a~1b") == 2 and loc.line("/a~1b/0") == 3 and loc.line("/a~1b/1/c~0") == 4


def test_outputs(run):
    report = run.report(profile(chassis(Assettag={})))
    data = json.loads(to_json(report))
    assert data["summary"]["by_rule"]["UNKNOWN_SCHEMA_OR_PROPERTY"] == 1
    assert "UNKNOWN_SCHEMA_OR_PROPERTY" in to_markdown(report)
    sarif = json.loads(to_sarif(report))
    assert sarif["version"] == "2.1.0"
    r = sarif["runs"][0]
    assert len(r["tool"]["driver"]["rules"]) == len(RULES)
    res = r["results"][0]
    assert res["level"] == "error" and r["tool"]["driver"]["rules"][res["ruleIndex"]]["id"] == res["ruleId"]
    assert res["locations"][0]["physicalLocation"]["region"]["startLine"] == report.diagnostics[0].line_number


def test_cli(run, redfish, tmp_path, capsys):
    run.write("Sample.v1_0_0.json", profile(chassis(Assettag={})))
    out = tmp_path / "out" / "lint.sarif"
    assert main([str(run.root), "--redfish", str(redfish), "--format", "sarif", "-o", str(out)]) == 0
    assert json.loads(out.read_text())["runs"][0]["results"]
    assert main([str(run.root), "--redfish", str(redfish), "--format", "markdown", "--fail-on", "error"]) == 1
    assert "# Profile lint results" in capsys.readouterr().out
    assert main([str(run.root), "--redfish", str(redfish), "--rule", "METADATA_MISMATCH",
                 "--fail-on", "info"]) == 0
    assert main([str(tmp_path / "missing"), "--redfish", str(redfish)]) == 2
    assert main(["--list-rules"]) == 0
