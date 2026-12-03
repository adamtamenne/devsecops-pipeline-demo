"""Tests for the SARIF 2.1.0 output of aggregate_findings.py (--sarif-out).

Validates the log structure: schema version, at least one run, a results
array, rule descriptors that match the results, severity-to-level mapping,
locations, CWE tags, and the evaluate_gate:<scanner> driver name.
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))

from aggregate_findings import (
    Finding,
    deduplicate,
    generate_sarif,
    generate_json,
    SARIF_INFO_URI,
)


def sample_findings():
    return [
        Finding(id="s1", tool="semgrep", rule_id="sqli", severity="critical",
                title="SQL injection", message="User input in SQL query",
                file="app/app.py", line=42, cwe="CWE-89", owasp="A03:2021"),
        Finding(id="s2", tool="semgrep", rule_id="xss", severity="medium",
                title="Reflected XSS", message="Unescaped output",
                file="app/app.py", line=88, cwe="CWE-79"),
        Finding(id="s3", tool="semgrep", rule_id="debug", severity="low",
                title="Debug mode enabled", message="Flask debug=True",
                file="app/app.py"),
        Finding(id="c1", tool="trivy", rule_id="CVE-2024-0001", severity="high",
                title="openssl vuln", message="Upgrade openssl"),
    ]


def build(scanner=None):
    return json.loads(generate_sarif(deduplicate(sample_findings()), scanner))


# ---------------------------------------------------------------------------
# Structure
# ---------------------------------------------------------------------------

def test_schema_version():
    log = build()
    assert log["version"] == "2.1.0", log["version"]
    assert "sarif-schema-2.1.0" in log["$schema"]


def test_at_least_one_run_with_results_array():
    log = build()
    assert isinstance(log["runs"], list) and len(log["runs"]) >= 1
    for run in log["runs"]:
        assert isinstance(run["results"], list)
    assert sum(len(r["results"]) for r in log["runs"]) == 4


def test_empty_findings_still_has_a_run():
    log = json.loads(generate_sarif([]))
    assert len(log["runs"]) == 1
    assert log["runs"][0]["results"] == []


def test_rule_descriptors_match_results():
    for run in build()["runs"]:
        rules = run["tool"]["driver"]["rules"]
        rule_ids = [r["id"] for r in rules]
        assert len(rule_ids) == len(set(rule_ids)), "duplicate rule descriptors"
        result_ids = {res["ruleId"] for res in run["results"]}
        assert set(rule_ids) == result_ids, (rule_ids, result_ids)
        for res in run["results"]:
            assert rules[res["ruleIndex"]]["id"] == res["ruleId"]
            assert rules[res["ruleIndex"]]["shortDescription"]["text"]


# ---------------------------------------------------------------------------
# Content
# ---------------------------------------------------------------------------

def test_driver_name_and_information_uri():
    log = build()
    names = sorted(r["tool"]["driver"]["name"] for r in log["runs"])
    assert names == ["evaluate_gate:container", "evaluate_gate:sast"], names
    for run in log["runs"]:
        assert run["tool"]["driver"]["informationUri"] == SARIF_INFO_URI


def test_scanner_filter():
    log = build("sast")
    assert len(log["runs"]) == 1
    run = log["runs"][0]
    assert run["tool"]["driver"]["name"] == "evaluate_gate:sast"
    assert {r["ruleId"] for r in run["results"]} == {"sqli", "xss", "debug"}


def test_severity_to_level_mapping():
    levels = {
        res["ruleId"]: res["level"]
        for run in build()["runs"] for res in run["results"]
    }
    assert levels == {
        "sqli": "error",          # critical
        "CVE-2024-0001": "error", # high
        "xss": "warning",         # medium
        "debug": "note",          # low
    }, levels


def test_message_and_location():
    run = build("sast")["runs"][0]
    by_id = {r["ruleId"]: r for r in run["results"]}
    sqli = by_id["sqli"]
    assert sqli["message"]["text"] == "User input in SQL query"
    phys = sqli["locations"][0]["physicalLocation"]
    assert phys["artifactLocation"]["uri"] == "app/app.py"
    assert phys["region"]["startLine"] == 42
    # File but no line -> no region
    assert "region" not in by_id["debug"]["locations"][0]["physicalLocation"]
    # No location at all -> no locations key
    cve = build("container")["runs"][0]["results"][0]
    assert "locations" not in cve


def test_cwe_in_rule_tags():
    rules = {r["id"]: r for r in build("sast")["runs"][0]["tool"]["driver"]["rules"]}
    assert "CWE-89" in rules["sqli"]["properties"]["tags"]
    assert "CWE-79" in rules["xss"]["properties"]["tags"]
    assert "properties" not in rules["debug"]


def test_json_output_unchanged():
    """Adding SARIF must not alter the existing JSON report shape."""
    out = json.loads(generate_json(deduplicate(sample_findings()), None, {}))
    assert set(out) == {"policy", "summary", "findings", "tool_coverage"}


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    passed = failed = 0
    for test in tests:
        try:
            test()
            passed += 1
            print(f"  PASS  {test.__name__}")
        except AssertionError as e:
            failed += 1
            print(f"  FAIL  {test.__name__}: {e}")
        except Exception as e:
            failed += 1
            print(f"  ERROR {test.__name__}: {type(e).__name__}: {e}")

    print(f"\n{passed} passed, {failed} failed out of {len(tests)} tests")
    sys.exit(1 if failed else 0)
