"""SARIF 2.1.0 output validated against the official OASIS schema plus required fields.

Schema: tests/fixtures/sarif/sarif-schema-2.1.0.json, copied from
https://github.com/oasis-tcs/sarif-spec (sarif-2.1/schema/sarif-schema-2.1.0.json).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from auditor.bootstrap.cli_wiring import build_exporters, build_local_scan_service
from auditor.ports.inbound import ScanCommand

jsonschema = pytest.importorskip("jsonschema")

ROOT = Path(__file__).resolve().parents[3]
SCHEMA = json.loads((ROOT / "tests/fixtures/sarif/sarif-schema-2.1.0.json").read_text("utf-8"))
SAMPLES = ROOT / "samples"


def sarif_for(*rel: str) -> dict:
    scan = build_local_scan_service().execute(
        ScanCommand(
            source_name="t",
            paths=[SAMPLES / r for r in rel],
            root=ROOT,
            triggered_by="cli",
            persist=False,
        )
    )
    return json.loads(build_exporters()["sarif"].export(scan))


@pytest.mark.parametrize(
    "files",
    [
        ("terraform/insecure.tf",),
        ("terraform/secure.tf",),
        ("cloudformation/insecure.yaml", "cloudformation/insecure.json"),
        ("terraform/insecure.tf", "cloudformation/secure.yaml"),
    ],
)
def test_sarif_validates_against_official_schema(files):
    doc = sarif_for(*files)
    validator = jsonschema.Draft4Validator(SCHEMA)
    errors = sorted(validator.iter_errors(doc), key=lambda e: list(e.path))
    assert not errors, [f"{list(e.path)}: {e.message}" for e in errors[:5]]


def test_sarif_required_fields():
    doc = sarif_for("terraform/insecure.tf")
    assert doc["version"] == "2.1.0" and doc["$schema"].endswith("sarif-2.1.0.json")
    (run,) = doc["runs"]
    driver = run["tool"]["driver"]
    assert driver["name"] == "iac-security-auditor" and driver["version"]
    rule_ids = [r["id"] for r in driver["rules"]]
    assert len(rule_ids) == len(set(rule_ids)) == 12
    for rule in driver["rules"]:
        assert rule["shortDescription"]["text"] and rule["fullDescription"]["text"]
        assert rule["help"]["text"]
        assert rule["defaultConfiguration"]["level"] in {"error", "warning", "note"}
        assert 0.0 <= float(rule["properties"]["security-severity"]) <= 10.0
    assert len(run["results"]) == 12
    for res in run["results"]:
        assert res["message"]["text"] and res["level"] in {"error", "warning", "note"}
        assert driver["rules"][res["ruleIndex"]]["id"] == res["ruleId"]
        loc = res["locations"][0]
        assert loc["physicalLocation"]["artifactLocation"]["uri"] == (
            "samples/terraform/insecure.tf"
        )
        assert loc["physicalLocation"]["region"]["startLine"] >= 1
        assert res["partialFingerprints"]["auditorFindingKey/v1"]


def test_sarif_clean_scan_has_empty_results_and_no_rules():
    run = sarif_for("terraform/secure.tf")["runs"][0]
    assert run["results"] == [] and run["tool"]["driver"]["rules"] == []
    assert run["properties"]["gate"] == "pass"


def test_sarif_never_contains_secret_values():
    text = json.dumps(sarif_for("terraform/insecure.tf", "cloudformation/insecure.yaml"))
    assert "FakePassword123!" not in text


def test_sarif_parse_errors_become_notifications(tmp_path):
    bad = tmp_path / "broken.tf"
    bad.write_text('resource "x" "y" {\n  a = \n', encoding="utf-8")
    scan = build_local_scan_service().execute(
        ScanCommand(source_name="t", paths=[bad], root=tmp_path, persist=False)
    )
    doc = json.loads(build_exporters()["sarif"].export(scan))
    jsonschema.Draft4Validator(SCHEMA).validate(doc)
    notes = doc["runs"][0]["invocations"][0]["toolExecutionNotifications"]
    assert "broken.tf" in notes[0]["message"]["text"]
