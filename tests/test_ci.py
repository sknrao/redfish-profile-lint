import json
import subprocess
from pathlib import Path

import pytest
import yaml

from fixtures import chassis, profile
from redfish_profile_lint.cli import main
from redfish_profile_lint.config import CONFIG_NAME, ConfigError, load_config
from redfish_profile_lint.fetch import DEFAULT_REF, FetchError, fetch_redfish

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def repo(run, redfish, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("REDFISH_PUBLICATIONS", raising=False)
    run.write("Sample.v1_0_0.json", profile(chassis(Assettag={})))
    out = tmp_path / "report.json"

    def lint(*args):
        code = main(["profiles", "--redfish", str(redfish), "-o", str(out), *args])
        return code, json.loads(out.read_text()) if code != 2 and out.exists() else None

    return lint


def config(text: str) -> Path:
    path = Path(CONFIG_NAME)
    path.write_text(text)
    return path


def test_baseline_hides_known_and_reports_new(repo, run):
    assert repo("--write-baseline", "baseline.json")[0] == 0
    code, report = repo("--baseline", "baseline.json", "--fail-on", "error")
    assert code == 0 and report["diagnostics"] == []
    assert report["suppressed"][0]["source"] == "baseline"
    assert report["profiles"][0]["diagnostic_count"] == 0

    run.write("Sample.v1_0_0.json", profile(chassis(Assettag={}, Nope={})))
    code, report = repo("--baseline", "baseline.json", "--fail-on", "error")
    assert code == 1 and [d["offending_value"] for d in report["diagnostics"]] == ["Nope"]


def test_baseline_is_independent_of_working_directory(repo, redfish, tmp_path, monkeypatch):
    repo("--write-baseline", "baseline.json")
    monkeypatch.chdir(tmp_path / "profiles")
    assert main([".", "--redfish", str(redfish), "--baseline", "../baseline.json", "--fail-on", "error"]) == 0


def test_stale_baseline_entries_are_reported(repo, run, capsys):
    repo("--write-baseline", "baseline.json")
    run.write("Sample.v1_0_0.json", profile())
    assert repo("--baseline", "baseline.json")[0] == 0
    assert "1 baseline entries no longer match" in capsys.readouterr().err


def test_invalid_baseline(repo, capsys):
    Path("bad.json").write_text("{}")
    assert repo("--baseline", "bad.json")[0] == 2
    assert "cannot read baseline" in capsys.readouterr().err


def test_suppression(repo):
    config('''
fail_on = "error"
[[suppress]]
rule = "UNKNOWN_SCHEMA_OR_PROPERTY"
file = "profiles/*.json"
pointer = "/Resources/Chassis"
reason = "Accepted for this release."
''')
    code, report = repo()
    assert code == 0 and report["suppressed"][0]["reason"] == "Accepted for this release."
    assert repo("--no-config", "--fail-on", "error")[0] == 1


def test_suppression_scope(repo):
    config('''
[[suppress]]
rule = "UNKNOWN_SCHEMA_OR_PROPERTY"
pointer = "/Resources/Chas"
reason = "Different resource."
''')
    assert repo("--fail-on", "error")[0] == 1


def test_disable_and_exclude(repo):
    config('disable = ["UNKNOWN_SCHEMA_OR_PROPERTY"]\nfail_on = "error"\n')
    assert repo()[0] == 0
    config('exclude = ["**/*.json"]\n')
    assert repo()[1]["profiles"] == []
    Path(CONFIG_NAME).unlink()
    assert repo("--disable", "UNKNOWN_SCHEMA_OR_PROPERTY", "--fail-on", "error")[0] == 0


def test_config_baseline_and_redfish(repo, redfish):
    repo("--write-baseline", "baseline.json")
    config(f'redfish = "{redfish.as_posix()}"\nbaseline = "baseline.json"\nfail_on = "error"\n')
    assert main(["profiles"]) == 0


@pytest.mark.parametrize("text,message", [
    ('[[suppress]]\nrule = "METADATA_MISMATCH"\n', "reason is required"),
    ('disable = ["NOPE"]\n', "unknown rule"),
    ('colour = "red"\n', "unknown setting"),
    ('fail_on = "always"\n', "fail_on"),
    ('exclude = "x"\n', "list of strings"),
    ('[[suppress]]\nrule = "METADATA_MISMATCH"\npointer = "x"\nreason = "r"\n', "JSON Pointer"),
    ("= broken", "cannot read"),
])
def test_config_errors(tmp_path, text, message):
    path = tmp_path / CONFIG_NAME
    path.write_text(text)
    with pytest.raises(ConfigError, match=message):
        load_config(path)


def test_multiple_targets_and_github_output(run, redfish, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    a = run.write("A.v1_0_0.json", profile(chassis(Assettag={}), name="A"))
    b = run.write("B.v1_0_0.json", profile(chassis(Nope={}), name="B"))
    run.write("C.v1_0_0.json", profile(chassis(Other={}), name="C"))
    sarif = tmp_path / "out.sarif"
    code = main(["--redfish", str(redfish), "--format", "github", "--sarif", str(sarif), "--fail-on", "error",
                 "--", str(a), str(b)])
    lines = capsys.readouterr().out.splitlines()
    assert code == 1 and len(lines) == 3
    assert lines[0].startswith("::error file=profiles/A.v1_0_0.json,line=")
    assert len(json.loads(sarif.read_text())["runs"][0]["results"]) == 2


def test_default_target_and_missing_schemas(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("REDFISH_PUBLICATIONS", raising=False)
    assert main([]) == 2
    assert "--fetch-redfish" in capsys.readouterr().err


def test_fetch_redfish_caches(tmp_path, monkeypatch):
    src = tmp_path / "src"
    for d in ("json-schema", "csdl", "profiles", "other"):
        (src / d).mkdir(parents=True)
        (src / d / "x").write_text("x")
    git = ["git", "-C", str(src), "-c", "user.name=t", "-c", "user.email=t@example.com"]
    subprocess.run([*git, "init", "-q"], check=True)
    subprocess.run([*git, "add", "."], check=True)
    subprocess.run([*git, "commit", "-qm", "init"], check=True)
    subprocess.run([*git, "tag", "r1"], check=True)
    monkeypatch.setenv("REDFISH_PROFILE_LINT_CACHE", str(tmp_path / "cache"))
    dest = fetch_redfish("r1", src.as_uri())
    assert (dest / "json-schema/x").exists() and not (dest / "other").exists()
    assert fetch_redfish("r1", "file:///missing") == dest
    with pytest.raises(FetchError):
        fetch_redfish("--upload-pack=x")
    with pytest.raises(FetchError):
        fetch_redfish("absent", src.as_uri())
    assert [p.name for p in (tmp_path / "cache").iterdir()] == [dest.name]


def test_action_and_examples():
    action = yaml.safe_load((ROOT / "action.yml").read_text())
    assert action["runs"]["using"] == "composite"
    assert action["inputs"]["redfish-ref"]["default"] == DEFAULT_REF
    workflow = yaml.safe_load((ROOT / "examples/redfish-profile-lint.yml").read_text())
    step = workflow["jobs"]["lint"]["steps"][1]
    assert set(step["with"]) <= set(action["inputs"])
    assert load_config(ROOT / "examples/redfish-profile-lint.toml").suppress
