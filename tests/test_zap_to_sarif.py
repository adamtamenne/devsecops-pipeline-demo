"""Tests for zap_to_sarif.py.

Checks that converted ZAP output is read by aggregate_findings.py as DAST,
with the severity, CWE and URL path it needs for gating and deduplication.
"""

import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))

from zap_to_sarif import convert
from aggregate_findings import (
    parse_sarif,
    deduplicate,
    discover_sarif,
    TOOL_TO_SCANNER,
    Finding,
)


ZAP_REPORT = {
    "@version": "2.15.0",
    "site": [{
        "@name": "http://localhost:5000",
        "alerts": [
            {
                "pluginid": "40012", "alertRef": "40012",
                "name": "Cross Site Scripting (Reflected)",
                "riskcode": "3", "cweid": "79", "count": "2",
                "desc": "<p>XSS &amp; friends</p>",
                "solution": "<p>Encode output.</p>",
                "instances": [
                    {"uri": "http://localhost:5000/search?q=x", "method": "GET"},
                    {"uri": "http://localhost:5000/search?q=y", "method": "GET"},
                ],
            },
            {
                "pluginid": "10038", "alertRef": "10038-1",
                "name": "Content Security Policy (CSP) Header Not Set",
                "riskcode": "2", "cweid": "693", "count": "1",
                "instances": [{"uri": "http://localhost:5000/", "method": "GET"}],
            },
            {
                "pluginid": "10096", "alertRef": "10096",
                "name": "Timestamp Disclosure",
                "riskcode": "0", "cweid": "-1", "count": "1",
                "instances": [{"uri": "http://localhost:5000/health", "method": "GET"}],
            },
        ],
    }],
}


def _write_and_parse(report):
    d = tempfile.mkdtemp()
    path = os.path.join(d, "zap-results.sarif")
    with open(path, "w") as fh:
        json.dump(convert(report), fh)
    return d, path, parse_sarif(path)


def test_tool_maps_to_dast():
    _, _, findings = _write_and_parse(ZAP_REPORT)
    assert {TOOL_TO_SCANNER[f.tool] for f in findings} == {"dast"}


def test_filename_discovered_as_dast():
    d, path, _ = _write_and_parse(ZAP_REPORT)
    assert discover_sarif(d) == {"dast": path}


def test_one_result_per_alert_with_severity():
    _, _, findings = _write_and_parse(ZAP_REPORT)
    sev = {f.rule_id: f.severity for f in findings}
    assert sev == {"40012": "high", "10038-1": "medium", "10096": "informational"}, sev


def test_cwe_and_uri_extracted():
    _, _, findings = _write_and_parse(ZAP_REPORT)
    xss = next(f for f in findings if f.rule_id == "40012")
    assert xss.cwe == "CWE-79"
    assert xss.uri == "/search"
    assert xss.file is None
    ts = next(f for f in findings if f.rule_id == "10096")
    assert ts.cwe is None


def test_duplicate_instances_collapsed():
    sarif = convert(ZAP_REPORT)
    xss = next(r for r in sarif["runs"][0]["results"] if r["ruleId"] == "40012")
    assert len(xss["locations"]) == 1


def test_html_stripped_from_descriptions():
    rule = next(r for r in convert(ZAP_REPORT)["runs"][0]["tool"]["driver"]["rules"]
                if r["id"] == "40012")
    assert rule["fullDescription"]["text"] == "XSS & friends"


def test_dast_merges_with_sast_on_cwe():
    _, _, findings = _write_and_parse(ZAP_REPORT)
    sast = Finding(id="s", tool="semgrep", rule_id="xss", severity="high",
                   title="XSS", message="", file="app/app.py", line=40, cwe="CWE-79")
    merged = [d for d in deduplicate(findings + [sast]) if d.canonical.cwe == "CWE-79"]
    assert len(merged) == 1
    assert merged[0].tools == ["semgrep", "zap"]


def test_empty_report():
    sarif = convert({"site": []})
    assert sarif["runs"][0]["results"] == []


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
