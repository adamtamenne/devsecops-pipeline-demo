"""Tests for aggregate_findings.py.

Uses synthetic SARIF data to validate parsing, deduplication,
policy evaluation, and report generation.
"""

import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))

from aggregate_findings import (
    parse_sarif,
    deduplicate,
    evaluate_policy,
    generate_markdown,
    generate_json,
    Finding,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def write_sarif(results, tool_name="test-tool", rules=None):
    """Write a minimal SARIF 2.1.0 file and return its path."""
    sarif = {
        "version": "2.1.0",
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "runs": [{
            "tool": {
                "driver": {
                    "name": tool_name,
                    "rules": rules or [],
                }
            },
            "results": results,
        }],
    }
    fd, path = tempfile.mkstemp(suffix=".sarif")
    with os.fdopen(fd, "w") as f:
        json.dump(sarif, f)
    return path


def write_policy(active_phase="phase_2"):
    """Write a minimal security-policy.yml and return its path."""
    policy = {
        "active_phase": active_phase,
        "phases": {
            "phase_1": {
                "description": "Observe only",
                "secrets":   {"block_on": [], "warn_on": ["all"], "exit_code": 0},
                "sast":      {"block_on": [], "warn_on": ["critical", "high"], "exit_code": 0},
                "sca":       {"block_on": [], "warn_on": ["critical"], "exit_code": 0},
                "container": {"block_on": [], "warn_on": ["critical"], "exit_code": 0},
                "dast":      {"block_on": [], "warn_on": ["high"], "exit_code": 0},
            },
            "phase_2": {
                "description": "Gate critical — block on critical/high",
                "secrets":   {"block_on": ["all"], "warn_on": [], "exit_code": 1},
                "sast":      {"block_on": ["critical", "high"], "warn_on": ["medium"], "exit_code": 1},
                "sca":       {"block_on": ["critical"], "warn_on": ["high"], "exit_code": 1},
                "container": {"block_on": ["critical"], "warn_on": ["high"], "exit_code": 1},
                "dast":      {"block_on": ["high"], "warn_on": ["medium"], "exit_code": 1},
            },
        },
    }
    fd, path = tempfile.mkstemp(suffix=".yml")
    with os.fdopen(fd, "w") as f:
        import yaml
        yaml.dump(policy, f)
    return path


# ---------------------------------------------------------------------------
# SARIF parsing
# ---------------------------------------------------------------------------

def test_parse_sarif_basic():
    """Parser extracts findings from a valid SARIF file."""
    path = write_sarif(
        tool_name="semgrep",
        rules=[{
            "id": "python.lang.security.sqli",
            "shortDescription": {"text": "SQL injection"},
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["CWE-89"]},
        }],
        results=[{
            "ruleId": "python.lang.security.sqli",
            "level": "error",
            "message": {"text": "SQL injection via string concat"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": "app/app.py"},
                    "region": {"startLine": 42},
                }
            }],
        }],
    )
    try:
        findings = parse_sarif(path)
        assert len(findings) == 1, f"Expected 1 finding, got {len(findings)}"
        f = findings[0]
        assert f.tool == "semgrep"
        assert f.severity == "high"       # error -> high
        assert f.cwe == "CWE-89"
        assert f.file == "app/app.py"
        assert f.line == 42
    finally:
        os.unlink(path)


def test_parse_sarif_empty():
    """Parser returns empty list for SARIF with no results."""
    path = write_sarif(tool_name="trivy", results=[])
    try:
        findings = parse_sarif(path)
        assert findings == [], f"Expected empty, got {findings}"
    finally:
        os.unlink(path)


def test_parse_sarif_no_location():
    """Parser handles results that have no location."""
    path = write_sarif(
        tool_name="gitleaks",
        results=[{
            "ruleId": "generic-api-key",
            "level": "error",
            "message": {"text": "API key detected"},
        }],
    )
    try:
        findings = parse_sarif(path)
        assert len(findings) == 1
        assert findings[0].file is None
        assert findings[0].line is None
    finally:
        os.unlink(path)


def test_parse_sarif_severity_mapping():
    """SARIF levels map to the correct normalised severities."""
    levels = {"error": "high", "warning": "medium", "note": "low", "none": "informational"}
    for sarif_level, expected in levels.items():
        path = write_sarif(results=[{
            "ruleId": "test",
            "level": sarif_level,
            "message": {"text": "test"},
        }])
        try:
            findings = parse_sarif(path)
            assert findings[0].severity == expected, (
                f"{sarif_level} -> expected {expected}, got {findings[0].severity}"
            )
        finally:
            os.unlink(path)


# ---------------------------------------------------------------------------
# Deduplication
# ---------------------------------------------------------------------------

def test_dedup_same_cwe_same_file():
    """Two findings with same CWE and same file merge into one."""
    findings = [
        Finding(id="a", tool="semgrep", rule_id="r1", severity="high",
                title="SQLi", message="", file="app.py", line=10, cwe="CWE-89"),
        Finding(id="b", tool="zap", rule_id="r2", severity="high",
                title="SQL Injection", message="", file="app.py", line=10, cwe="CWE-89"),
    ]
    result = deduplicate(findings)
    assert len(result) == 1, f"Expected 1 deduped, got {len(result)}"
    assert sorted(result[0].tools) == ["semgrep", "zap"]


def test_dedup_same_cwe_different_file():
    """Same CWE in different files stays separate."""
    findings = [
        Finding(id="a", tool="semgrep", rule_id="r1", severity="high",
                title="SQLi", message="", file="app.py", line=10, cwe="CWE-89"),
        Finding(id="b", tool="semgrep", rule_id="r1", severity="high",
                title="SQLi", message="", file="api.py", line=20, cwe="CWE-89"),
    ]
    result = deduplicate(findings)
    assert len(result) == 2, f"Expected 2, got {len(result)}"


def test_dedup_dast_sast_cross_tool():
    """DAST finding (no file) merges with SAST finding (file) on same CWE."""
    findings = [
        Finding(id="a", tool="semgrep", rule_id="r1", severity="high",
                title="SQLi", message="", file="app.py", line=42, cwe="CWE-89"),
        Finding(id="b", tool="zap", rule_id="40018", severity="high",
                title="SQL Injection", message="", uri="/search", cwe="CWE-89"),
    ]
    result = deduplicate(findings)
    assert len(result) == 1
    assert "semgrep" in result[0].tools
    assert "zap" in result[0].tools


def test_dedup_no_cwe_stays_separate():
    """Findings without CWE are never merged across tools."""
    findings = [
        Finding(id="a", tool="semgrep", rule_id="r1", severity="medium",
                title="Debug mode", message="", file="app.py", line=100),
        Finding(id="b", tool="trivy", rule_id="r2", severity="medium",
                title="Debug mode", message="", file="app.py", line=100),
    ]
    result = deduplicate(findings)
    assert len(result) == 2, f"Expected 2 (no CWE, no merge), got {len(result)}"


def test_dedup_line_proximity():
    """Findings within line_proximity merge; beyond do not."""
    findings = [
        Finding(id="a", tool="semgrep", rule_id="r1", severity="high",
                title="XSS", message="", file="app.py", line=10, cwe="CWE-79"),
        Finding(id="b", tool="snyk", rule_id="r2", severity="high",
                title="XSS", message="", file="app.py", line=14, cwe="CWE-79"),
    ]
    # Default proximity is 5 — lines 10 and 14 are within range
    close = deduplicate(findings, line_proximity=5)
    assert len(close) == 1

    # Proximity 2 — lines 10 and 14 are too far apart
    far = deduplicate(findings, line_proximity=2)
    assert len(far) == 2


def test_dedup_preserves_severity_order():
    """Deduplicated findings are sorted critical → informational."""
    findings = [
        Finding(id="a", tool="t", rule_id="r", severity="low",
                title="Low", message=""),
        Finding(id="b", tool="t", rule_id="r", severity="critical",
                title="Crit", message=""),
        Finding(id="c", tool="t", rule_id="r", severity="high",
                title="High", message=""),
    ]
    result = deduplicate(findings)
    severities = [d.canonical.severity for d in result]
    assert severities == ["critical", "high", "low"]


# ---------------------------------------------------------------------------
# Policy evaluation
# ---------------------------------------------------------------------------

def test_policy_pass():
    """No blocking findings → overall PASS."""
    deduped = [
        # low-severity SAST finding — not in phase_2 block_on
        type("D", (), {
            "canonical": Finding(id="a", tool="semgrep", rule_id="r",
                                 severity="low", title="t", message=""),
            "tools": ["semgrep"], "duplicates": [],
        })(),
    ]
    policy_path = write_policy("phase_2")
    try:
        result = evaluate_policy(deduped, policy_path)
        assert result["overall"] == "PASS"
    finally:
        os.unlink(policy_path)


def test_policy_fail_on_high_sast():
    """High-severity SAST finding blocks in phase_2."""
    deduped = [
        type("D", (), {
            "canonical": Finding(id="a", tool="semgrep", rule_id="r",
                                 severity="high", title="SQLi", message=""),
            "tools": ["semgrep"], "duplicates": [],
        })(),
    ]
    policy_path = write_policy("phase_2")
    try:
        result = evaluate_policy(deduped, policy_path)
        assert result["overall"] == "FAIL"
        assert result["gates"]["sast"]["decision"] == "FAIL"
    finally:
        os.unlink(policy_path)


def test_policy_phase1_observe_only():
    """Phase 1 never blocks, even on high findings."""
    deduped = [
        type("D", (), {
            "canonical": Finding(id="a", tool="semgrep", rule_id="r",
                                 severity="high", title="SQLi", message=""),
            "tools": ["semgrep"], "duplicates": [],
        })(),
    ]
    policy_path = write_policy("phase_1")
    try:
        result = evaluate_policy(deduped, policy_path)
        assert result["overall"] == "PASS", (
            f"Phase 1 should never block, got {result['overall']}"
        )
        assert result["gates"]["sast"]["decision"] == "WARN"
    finally:
        os.unlink(policy_path)


# ---------------------------------------------------------------------------
# Output generation
# ---------------------------------------------------------------------------

def test_markdown_contains_scorecard():
    """Markdown output includes the scorecard table."""
    deduped = [
        type("D", (), {
            "canonical": Finding(id="a", tool="semgrep", rule_id="r",
                                 severity="high", title="Test finding", message="msg"),
            "tools": ["semgrep"], "duplicates": [],
        })(),
    ]
    policy_path = write_policy("phase_2")
    try:
        policy_result = evaluate_policy(deduped, policy_path)
    finally:
        os.unlink(policy_path)

    tool_stats = {"sast": {"display": "Semgrep (SAST)", "raw": 1}}
    md = generate_markdown(deduped, policy_result, tool_stats)

    assert "Security Scorecard" in md
    assert "Security Pipeline Report" in md
    assert "Test finding" in md
    assert "FAIL" in md


def test_json_structure():
    """JSON output has the expected top-level keys."""
    deduped = [
        type("D", (), {
            "canonical": Finding(id="a", tool="semgrep", rule_id="r",
                                 severity="high", title="Test", message=""),
            "tools": ["semgrep"], "duplicates": [],
        })(),
    ]
    tool_stats = {"sast": {"display": "Semgrep", "raw": 1}}
    raw = generate_json(deduped, None, tool_stats)
    data = json.loads(raw)

    assert "summary" in data
    assert "findings" in data
    assert "tool_coverage" in data
    assert data["summary"]["total_deduplicated"] == 1


def test_cross_tool_section_in_markdown():
    """Markdown shows cross-tool detection section when findings overlap."""
    findings = [
        Finding(id="a", tool="semgrep", rule_id="r1", severity="high",
                title="SQL Injection", message="", file="app.py", line=42,
                cwe="CWE-89"),
        Finding(id="b", tool="zap", rule_id="40018", severity="high",
                title="SQL Injection", message="", uri="/search",
                cwe="CWE-89"),
    ]
    deduped = deduplicate(findings)
    tool_stats = {
        "sast": {"display": "Semgrep (SAST)", "raw": 1},
        "dast": {"display": "ZAP (DAST)", "raw": 1},
    }
    md = generate_markdown(deduped, None, tool_stats)
    assert "Cross-Tool Detection" in md
    assert "CWE-89" in md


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
