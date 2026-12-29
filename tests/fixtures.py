import json
from pathlib import Path

import pytest

from redfish_profile_lint.engine import lint
from redfish_profile_lint.models import Diagnostic
from redfish_profile_lint.schemas import SchemaIndex

BASE = "http://redfish.dmtf.org/schemas/v1/"
IDREF = {"$ref": BASE + "odata-v4.json#/definitions/idRef"}


def link(name):
    return {"$ref": f"{BASE}{name}.json#/definitions/{name}", "readonly": True}


def ro(**kw):
    return {"type": "string", "readonly": True, **kw}


def rw(**kw):
    return {"type": "string", "readonly": False, **kw}


def obj(props, **kw):
    return {"type": "object", "additionalProperties": False, "properties": props, **kw}


def ref(name):
    return {"$ref": f"#/definitions/{name}"}


def profile_schema(new: bool) -> dict:
    levels = ["Mandatory", "Recommended", "IfImplemented", "Conditional", "None"] + (["Supported"] if new else [])
    writes = ["Mandatory", "Recommended", "None"] + (["Supported"] if new else [])
    strict = {"additionalProperties": False} if new else {}
    props_map = {"type": "object", "patternProperties": {"^.*$": ref("PropertyProfile")}}
    conds = {"type": "array", "items": ref("Condition")}
    resource = {"MinVersion": ref("MinVersion"), "Repository": {"type": "string"},
                "ReadRequirement": ref("ReadRequirement"), "Purpose": ref("Purpose"),
                "ConditionalRequirements": conds, "PropertyRequirements": props_map,
                "ActionRequirements": {"type": "object", "patternProperties": {"^.*$": ref("ActionProfile")}}}
    prop = {"ReadRequirement": ref("ReadRequirement"), "WriteRequirement": ref("WriteRequirement"),
            "Purpose": ref("Purpose"), "MinCount": {"type": "integer"}, "MinSupportValues": ref("MinSupportValues"),
            "Comparison": ref("Comparison"), "Values": ref("Values"), "ConditionalRequirements": conds,
            "PropertyRequirements": props_map}
    action = {"ReadRequirement": ref("ReadRequirement"), "Purpose": ref("Purpose"),
              "Parameters": {"type": "object", "patternProperties": {"^.*$": obj({
                  "ReadRequirement": ref("ReadRequirement"),
                  "ParameterValues": {"type": "array", "items": {"type": "string"}},
                  "RecommendedValues": {"type": "array", "items": {"type": "string"}}})}}}
    cond = {"ReadRequirement": ref("ReadRequirement"), "WriteRequirement": ref("WriteRequirement"),
            "Purpose": ref("Purpose"), "SubordinateToResource": {"type": "array"},
            "Comparison": ref("Comparison"), "CompareProperty": {"type": "string"},
            "CompareValues": {"type": "array", "items": {"type": ["boolean", "number", "string"]}}}
    protocol = {"MinVersion": ref("MinVersion")}
    defs = {
        "MinVersion": {"type": "string", "pattern": r"^\d+\.\d+(\.\d+)?$"},
        "Purpose": {"type": "string"},
        "ReadRequirement": {"type": "string", "enum": levels},
        "WriteRequirement": {"type": "string", "enum": writes},
        "MinSupportValues": {"type": "array", "items": {"type": "string"}},
        "Comparison": {"type": "string", "enum": ["AnyOf", "Equal", "Pattern", "Present"]},
        "Values": {"type": "array", "items": {"type": ["boolean", "number", "string"]}},
        "RegistryProfile": obj({"ReadRequirement": ref("ReadRequirement")}),
    }
    res_entry = ref("ResourceProfile")
    if new:
        defs["URIs"] = {"type": "array", "items": {"type": "string"}}
        defs["ResourceUseCases"] = obj({"UseCases": {"type": "array", "items": ref("ResourceProfile")}},
                                       required=["UseCases"])
        res_entry = {"oneOf": [ref("ResourceProfile"), ref("ResourceUseCases")]}
        resource |= {"URIs": ref("URIs"), "UseCaseTitle": {"type": "string"},
                     "UseCaseKeyProperty": {"type": "string"}, "UseCaseKeyValues": ref("Values"),
                     "UseCaseComparison": ref("Comparison"),
                     "UseCaseType": {"type": "string", "enum": ["Normal", "ChassisType"]}}
        prop |= {"ReplacesProperty": {"type": "string"}, "ReplacedByProperty": {"type": "string"},
                 "Priority": {"type": "integer", "minimum": 1}}
        action["ActionInfo"] = {"type": "string", "enum": ["Mandatory", "None"]}
        cond |= {"CompareType": ref("Comparison"), "Values": ref("Values"), "URIs": ref("URIs")}
        protocol["DeepPATCH"] = {"type": "string", "enum": ["Mandatory", "None"]}
    defs |= {"ResourceProfile": {"type": "object", "properties": resource, **strict},
             "PropertyProfile": {"type": "object", "properties": prop, **strict},
             "ActionProfile": obj(action),
             "Condition": {"type": "object", "properties": cond, **strict}}
    top = {"SchemaDefinition": {"type": "string"}, "ProfileName": {"type": "string"},
           "ProfileVersion": {"type": "string", "pattern": r"^\d+\.\d+\.\d+$"},
           "ProfileType": {"type": "string", "enum": ["Interop", "Product"]},
           "Purpose": ref("Purpose"),
           "RequiredProfiles": {"type": "object", "patternProperties": {
               "^.*$": {"type": "object", "properties": {"MinVersion": ref("MinVersion")}}}},
           "Protocol": {"type": "object", "properties": protocol, **strict},
           "Resources": {"type": "object", "patternProperties": {"^.*$": res_entry}},
           "Registries": {"type": "object", "patternProperties": {"^.*$": ref("RegistryProfile")}}}
    return {"type": "object", "properties": top, "definitions": defs, **strict}


URIS = {
    "ServiceRoot": ["/redfish/v1/"],
    "Chassis": ["/redfish/v1/Chassis/{ChassisId}"],
    "ChassisCollection": ["/redfish/v1/Chassis"],
    "Power": ["/redfish/v1/Chassis/{ChassisId}/Power"],
    "PowerSubsystem": ["/redfish/v1/Chassis/{ChassisId}/PowerSubsystem"],
    "UpdateService": ["/redfish/v1/UpdateService"],
    "SoftwareInventory": ["/redfish/v1/UpdateService/FirmwareInventory/{SoftwareInventoryId}"],
    "Sensor": ["/redfish/v1/Chassis/{ChassisId}/Sensors/{SensorId}"],
    "Port": ["/redfish/v1/Chassis/{ChassisId}/NetworkAdapters/{NetworkAdapterId}/Ports/{PortId}"],
}


@pytest.fixture(scope="session")
def redfish(tmp_path_factory) -> Path:
    root = tmp_path_factory.mktemp("redfish")
    js, csdl, prof = root / "json-schema", root / "csdl", root / "profiles"
    for d in (js, csdl, prof):
        d.mkdir()

    def put(name, data):
        (js / name).write_text(json.dumps(data))

    put("odata-v4.json", {"definitions": {"idRef": obj({"@odata.id": ro()})}})
    put("redfish-payload-annotations.v1_0_0.json", {"properties": {
        "@Redfish.Settings": obj({"SettingsObject": IDREF}), "@odata.id": ro()}})

    def resource(name, versions: dict[str, dict]):
        put(f"{name}.json", {"definitions": {name: {"anyOf": [IDREF] + [
            {"$ref": f"{BASE}{name}.{v}.json#/definitions/{name}"} for v in versions]}}})
        for v, defs in versions.items():
            put(f"{name}.{v}.json", {"definitions": defs})

    def chassis(types, extra=None, changed=True):
        return {
            "Chassis": obj({"Id": ro(), "AssetTag": rw(), "ChassisType": {**ref("ChassisType"), "readonly": True},
                            "Power": link("Power"), "PowerSubsystem": link("PowerSubsystem"),
                            "Changed": {"type": "string", "readonly": changed},
                            "Mode": {"anyOf": [ref("ChassisType"), {"type": "null"}], "readonly": False},
                            "Links": ref("Links"), "Actions": ref("Actions"),
                            "Oem": {"type": "object", "additionalProperties": True}, **(extra or {})}),
            "ChassisType": {"type": "string", "enum": types},
            "Links": obj({"ManagedBy": {"type": "array", "items": link("Chassis"), "readonly": True}}),
            "Actions": obj({"#Chassis.Reset": ref("Reset")}),
            "Reset": obj({}, parameters={"ResetType": {"type": "string", "enum": ["On", "ForceOff"]}}),
        }

    resource("Chassis", {"v1_0_0": chassis(["Rack"], changed=False),
                         "v1_1_0": chassis(["Rack", "Sled"], {"Model": ro()})})
    resource("Power", {"v1_0_0": {"Power": obj({"PowerControl": {"type": "array", "items": ref("PowerControl")}}),
                                  "PowerControl": obj({"PowerConsumedWatts": {"type": "number", "readonly": True}})}})
    resource("PowerSubsystem", {"v1_0_0": {"PowerSubsystem": obj({"Id": ro()})}})
    resource("ServiceRoot", {"v1_0_0": {"ServiceRoot": obj({"UpdateService": link("UpdateService"),
                                                            "Chassis": link("ChassisCollection")})}})
    resource("UpdateService", {"v1_0_0": {"UpdateService": obj({"Id": ro()})}})
    resource("SoftwareInventory", {"v1_0_0": {"SoftwareInventory": obj({"Version": ro()})}})
    resource("Sensor", {"v1_0_0": {"Sensor": obj({"Reading": {"type": "number", "readonly": True}})}})
    resource("Port", {"v1_0_0": {"Port": obj({"Id": ro()})}})
    put("ChassisCollection.json", {"definitions": {"ChassisCollection": {"anyOf": [IDREF, obj(
        {"Members": {"type": "array", "items": link("Chassis"), "readonly": True}})]}}})

    for name, uris in URIS.items():
        strings = "\n".join(f"<String>{u}</String>" for u in uris)
        (csdl / f"{name}_v1.xml").write_text(
            '<edmx:Edmx xmlns:edmx="http://docs.oasis-open.org/odata/ns/edmx"><edmx:DataServices>'
            '<Schema xmlns="http://docs.oasis-open.org/odata/ns/edm" Namespace="X">'
            f'<EntityType Name="{name}"><Annotation Term="Redfish.Uris"><Collection>\n{strings}\n'
            "</Collection></Annotation></EntityType></Schema></edmx:DataServices></edmx:Edmx>")

    (prof / "RedfishInteroperabilityProfile.v1_0_0.json").write_text(json.dumps(profile_schema(False)))
    (prof / "RedfishInteroperabilityProfile.v1_6_0.json").write_text(json.dumps(profile_schema(True)))
    (prof / "RedfishInteroperabilityProfile.v1_5_0.json").write_text("{broken")
    (prof / "RedfishInteroperabilityProfile.v1_5_1.json").write_text(json.dumps(profile_schema(False)))
    return root


@pytest.fixture(scope="session")
def schemas(redfish) -> SchemaIndex:
    return SchemaIndex(redfish)


def profile(resources=None, name="Sample", version="1.0.0", **kw) -> dict:
    return {"SchemaDefinition": "RedfishInteroperabilityProfile.v1_6_0", "ProfileName": name,
            "ProfileVersion": version, "Protocol": {"MinVersion": "1.6"},
            "Resources": resources if resources is not None else {"Chassis": {"PropertyRequirements": {"Id": {}}}},
            **kw}


def chassis(**props) -> dict:
    return {"Chassis": {"PropertyRequirements": props}}


class Runner:
    def __init__(self, root: Path, schemas: SchemaIndex):
        self.root, self.schemas = root, schemas

    def write(self, rel: str, data) -> Path:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data if isinstance(data, str) else json.dumps(data, indent=2), encoding="utf-8")
        return path

    def report(self, data, rel="Sample.v1_0_0.json", rule=None):
        self.write(rel, data)
        return lint(self.root, self.schemas, rules={rule} if rule else None)

    def __call__(self, data, rule, rel="Sample.v1_0_0.json") -> list[Diagnostic]:
        return list(self.report(data, rel, rule).diagnostics)


@pytest.fixture
def run(tmp_path, schemas) -> Runner:
    return Runner(tmp_path / "profiles", schemas)
