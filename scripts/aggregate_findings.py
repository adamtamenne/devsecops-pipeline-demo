#!/usr/bin/env python3
"""
Security Findings Aggregator

Collects SARIF output from all pipeline scanners, normalizes findings
into a common schema, deduplicates cross-tool detections, applies
policy gates from security-policy.yml, and generates a unified report.

Five scanners produce five separate result sets. This script answers
the question those separate results can't: "what is the actual security
posture of this change, after removing noise and double-counts?"

Usage:
    python aggregate_findings.py --results-dir ./results/
    python aggregate_findings.py --results-dir ./results/ --policy security-policy.yml
    python aggregate_findings.py --results-dir ./results/ --format markdown
    python aggregate_findings.py --results-dir ./results/ --format json
    python aggregate_findings.py --results-dir ./results/ --format all --output-dir ./reports/
    python aggregate_findings.py --results-dir ./results/ --sarif-out gate.sarif
    python aggregate_findings.py --results-dir ./results/ --sarif-out sast.sarif --scanner sast

Expected SARIF files in results-dir (names are matched by substring):
    *semgrep*    → SAST
    *snyk*       → SCA
    *gitleaks*   → Secrets
    *trivy*      → Container
    *zap*        → DAST

Exit codes:
    0 = PASS (no findings exceed the active policy phase's block threshold)
    1 = FAIL (blocking findings detected under current policy phase)
"""

import argparse
import json
import os
import re
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, List, Dict

import yaml


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    """Normalized finding from any scanner."""
    id: str
    tool: str
    rule_id: str
    severity: str           # critical, high, medium, low, informational
    title: str
    message: str
    file: Optional[str] = None
    line: Optional[int] = None
    cwe: Optional[str] = None
    owasp: Optional[str] = None
    uri: Optional[str] = None   # DAST findings carry a URL path, not a file


@dataclass
class DeduplicatedFinding:
    """A finding potentially detected by more than one tool."""
    canonical: Finding
    tools: List[str] = field(default_factory=list)
    duplicates: List[Finding] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Constants / mappings
# ---------------------------------------------------------------------------

SARIF_SEVERITY_MAP = {
    "error":   "high",
    "warning": "medium",
    "note":    "low",
    "none":    "informational",
}

# Maps the tool name that appears inside a SARIF file to the pipeline stage
# name used in security-policy.yml.
TOOL_TO_SCANNER = {
    "semgrep":   "sast",
    "snyk":      "sca",
    "gitleaks":  "secrets",
    "trivy":     "container",
    "zap":       "dast",
    "owasp zap": "dast",
}

TOOL_DISPLAY = {
    "semgrep":   "Semgrep (SAST)",
    "snyk":      "Snyk (SCA)",
    "gitleaks":  "Gitleaks (Secrets)",
    "trivy":     "Trivy (Container)",
    "zap":       "ZAP (DAST)",
    "owasp zap": "ZAP (DAST)",
}

SEVERITY_ORDER = {
    "critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4,
}

SEVERITY_BADGE = {
    "critical": "🔴", "high": "🟠", "medium": "🟡",
    "low": "🔵", "informational": "⚪",
}


# ---------------------------------------------------------------------------
# SARIF 2.1.0 parser
# ---------------------------------------------------------------------------

CWE_RE = re.compile(r"CWE-\d+")


def _extract_cwe(obj):
    """Pull a CWE identifier out of SARIF rule metadata."""
    # properties.tags
    for tag in obj.get("properties", {}).get("tags", []):
        m = CWE_RE.search(tag)
        if m:
            return m.group()
    # relationships[].target.id
    for rel in obj.get("relationships", []):
        tid = rel.get("target", {}).get("id", "")
        m = CWE_RE.search(tid)
        if m:
            return m.group()
    return None


def _extract_owasp(obj):
    """Pull an OWASP category out of SARIF rule metadata."""
    for tag in obj.get("properties", {}).get("tags", []):
        if tag.startswith("A") and ":20" in tag:   # e.g. A03:2021
            return tag
    return None


def parse_sarif(path: str) -> List[Finding]:
    """Parse a SARIF 2.1.0 file into normalised Finding objects."""
    with open(path) as fh:
        data = json.load(fh)

    findings: List[Finding] = []

    for run in data.get("runs", []):
        tool_name = (
            run.get("tool", {}).get("driver", {}).get("name", "unknown")
        ).lower()

        # Build a rule-id → metadata lookup
        rules: Dict[str, dict] = {}
        for rule in run.get("tool", {}).get("driver", {}).get("rules", []):
            rid = rule.get("id", "")
            rules[rid] = {
                "name": rule.get("shortDescription", {}).get("text", rid),
                "desc": rule.get("fullDescription", {}).get("text", ""),
                "level": rule.get("defaultConfiguration", {}).get(
                    "level", "warning"
                ),
                "cwe":   _extract_cwe(rule),
                "owasp": _extract_owasp(rule),
            }

        for result in run.get("results", []):
            rid = result.get("ruleId", "unknown")
            rmeta = rules.get(rid, {})

            level = result.get("level", rmeta.get("level", "warning"))
            severity = SARIF_SEVERITY_MAP.get(level, "medium")

            # Location
            file_path = line_num = uri = None
            locs = result.get("locations", [])
            if locs:
                phys = locs[0].get("physicalLocation", {})
                file_path = phys.get("artifactLocation", {}).get("uri")
                line_num = phys.get("region", {}).get("startLine")
                uri = locs[0].get("logicalLocation", {}).get(
                    "fullyQualifiedName"
                )

            cwe = _extract_cwe(result) or rmeta.get("cwe")

            findings.append(Finding(
                id=f"{tool_name}:{rid}:{file_path or ''}:{line_num or ''}",
                tool=tool_name,
                rule_id=rid,
                severity=severity,
                title=rmeta.get("name",
                                result.get("message", {}).get("text", rid)),
                message=result.get("message", {}).get("text", ""),
                file=file_path,
                line=line_num,
                cwe=cwe,
                owasp=rmeta.get("owasp"),
                uri=uri,
            ))

    return findings


# ---------------------------------------------------------------------------
# Deduplication
# ---------------------------------------------------------------------------

def deduplicate(
    findings: List[Finding], line_proximity: int = 5
) -> List[DeduplicatedFinding]:
    """Merge findings that are almost certainly the same real issue.

    Two findings are considered duplicates when they share:
      • the same CWE, AND
      • the same file (or both lack a file), AND
      • lines within *line_proximity* of each other (or both lack a line).

    DAST findings (no file, only a URI) are merged with SAST findings
    that share a CWE—the DAST tool confirmed at runtime what SAST
    found in source.

    Findings without a CWE are never merged across tools because there
    is no reliable signal to correlate on.
    """
    by_cwe: Dict[str, List[Finding]] = defaultdict(list)
    no_cwe: List[Finding] = []

    for f in findings:
        if f.cwe:
            by_cwe[f.cwe].append(f)
        else:
            no_cwe.append(f)

    deduped: List[DeduplicatedFinding] = []

    for _cwe, group in by_cwe.items():
        clusters: List[List[Finding]] = []
        for finding in group:
            merged = False
            for cluster in clusters:
                anchor = cluster[0]
                same_file = anchor.file == finding.file
                both_no_file = anchor.file is None and finding.file is None
                lines_close = (
                    anchor.line is None
                    or finding.line is None
                    or abs(anchor.line - finding.line) <= line_proximity
                )
                # DAST ↔ SAST: one has a file, the other has a URI
                dast_sast = (
                    (anchor.file is None) != (finding.file is None)
                    and (anchor.uri or finding.uri)
                )
                if (same_file or both_no_file or dast_sast) and lines_close:
                    cluster.append(finding)
                    merged = True
                    break
            if not merged:
                clusters.append([finding])

        for cluster in clusters:
            # Prefer the finding with the richest location as canonical.
            canonical = sorted(
                cluster,
                key=lambda f: (f.file is not None, f.line is not None),
                reverse=True,
            )[0]
            deduped.append(DeduplicatedFinding(
                canonical=canonical,
                tools=sorted({f.tool for f in cluster}),
                duplicates=[f for f in cluster if f.id != canonical.id],
            ))

    for f in no_cwe:
        deduped.append(DeduplicatedFinding(
            canonical=f, tools=[f.tool], duplicates=[],
        ))

    deduped.sort(key=lambda d: SEVERITY_ORDER.get(d.canonical.severity, 9))
    return deduped


# ---------------------------------------------------------------------------
# Policy gate evaluation
# ---------------------------------------------------------------------------

def evaluate_policy(
    deduped: List[DeduplicatedFinding], policy_path: str
) -> Optional[dict]:
    """Return per-scanner gate decisions and an overall verdict."""
    if not os.path.exists(policy_path):
        return None

    with open(policy_path) as fh:
        policy = yaml.safe_load(fh)

    active_phase = policy["active_phase"]
    phase_cfg = policy["phases"][active_phase]

    # Bucket findings by scanner
    by_scanner: Dict[str, List[DeduplicatedFinding]] = defaultdict(list)
    for d in deduped:
        scanner = TOOL_TO_SCANNER.get(d.canonical.tool, d.canonical.tool)
        by_scanner[scanner].append(d)

    gates = {}
    overall_blocked = False

    for scanner in ("secrets", "sast", "sca", "container", "dast"):
        cfg = phase_cfg.get(scanner, {})
        block_on = cfg.get("block_on", [])
        warn_on = cfg.get("warn_on", [])
        stage_findings = by_scanner.get(scanner, [])

        blocking = warning = 0
        for d in stage_findings:
            sev = d.canonical.severity
            if "all" in block_on or sev in block_on:
                blocking += 1
            elif "all" in warn_on or sev in warn_on:
                warning += 1

        if blocking > 0:
            decision = "FAIL"
            overall_blocked = True
        elif warning > 0:
            decision = "WARN"
        elif stage_findings:
            decision = "PASS (below threshold)"
        else:
            decision = "PASS"

        gates[scanner] = {
            "decision": decision,
            "total":    len(stage_findings),
            "blocking": blocking,
            "warnings": warning,
        }

    return {
        "phase":       active_phase,
        "description": phase_cfg["description"],
        "gates":       gates,
        "overall":     "FAIL" if overall_blocked else "PASS",
    }


# ---------------------------------------------------------------------------
# Output: Markdown
# ---------------------------------------------------------------------------

def _tool_name(tool: str) -> str:
    return TOOL_DISPLAY.get(tool, tool)


def generate_markdown(
    deduped: List[DeduplicatedFinding],
    policy_result: Optional[dict],
    tool_stats: Dict[str, dict],
) -> str:
    lines: List[str] = []

    # --- Header + overall verdict ---
    lines.append("# Security Pipeline Report")
    lines.append("")

    if policy_result:
        verdict = policy_result["overall"]
        icon = "✅" if verdict == "PASS" else "❌"
        phase = policy_result["phase"].replace("_", " ").title()
        lines.append(
            f"**Overall: {icon} {verdict}** &nbsp;|&nbsp; "
            f"Policy: {phase} ({policy_result['description']})"
        )
        lines.append("")

    # --- Scorecard ---
    lines.append("## Security Scorecard")
    lines.append("")
    lines.append("| Stage | Scanner | Findings | Blocking | Decision |")
    lines.append("|-------|---------|----------|----------|----------|")

    if policy_result:
        stages = [
            ("1 — Secrets",   "secrets"),
            ("2 — SAST",      "sast"),
            ("3 — SCA",       "sca"),
            ("4 — Container", "container"),
            ("5 — DAST",      "dast"),
        ]
        for label, scanner in stages:
            g = policy_result["gates"].get(scanner, {})
            dec = g.get("decision", "N/A")
            total = g.get("total", 0)
            blk = g.get("blocking", 0)
            ic = "✅" if "PASS" in dec else ("⚠️" if dec == "WARN" else "❌")
            tname = tool_stats.get(scanner, {}).get("display", scanner)
            lines.append(
                f"| {label} | {tname} | {total} | {blk} | {ic} {dec} |"
            )
    lines.append("")

    # --- Summary ---
    total_raw = sum(s.get("raw", 0) for s in tool_stats.values())
    total_dedup = len(deduped)
    multi = sum(1 for d in deduped if len(d.tools) > 1)

    lines.append("## Summary")
    lines.append("")
    lines.append(
        f"- **{total_raw}** total findings across "
        f"{len(tool_stats)} scanner(s)"
    )
    lines.append(
        f"- **{total_dedup}** unique findings after deduplication"
    )
    if multi:
        lines.append(
            f"- **{multi}** finding(s) detected by multiple tools "
            "(cross-validated)"
        )
    lines.append("")

    # Severity breakdown
    sev_counts: Dict[str, int] = defaultdict(int)
    for d in deduped:
        sev_counts[d.canonical.severity] += 1

    if sev_counts:
        lines.append("### By Severity")
        lines.append("")
        for sev in ("critical", "high", "medium", "low", "informational"):
            c = sev_counts.get(sev, 0)
            if c:
                lines.append(
                    f"- {SEVERITY_BADGE.get(sev, '⚪')} "
                    f"**{sev.capitalize()}**: {c}"
                )
        lines.append("")

    # --- Findings table ---
    if deduped:
        lines.append("## Findings")
        lines.append("")
        lines.append(
            "| # | Severity | CWE | Finding | Location | Detected By |"
        )
        lines.append(
            "|---|----------|-----|---------|----------|-------------|"
        )
        for i, d in enumerate(deduped, 1):
            f = d.canonical
            sev = f"{SEVERITY_BADGE.get(f.severity, '⚪')} {f.severity.capitalize()}"
            cwe = f.cwe or "—"
            title = (f.title[:60] + "…") if len(f.title) > 60 else f.title
            if f.file and f.line:
                loc = f"`{f.file}:{f.line}`"
            elif f.file:
                loc = f"`{f.file}`"
            elif f.uri:
                loc = f"`{f.uri}`"
            else:
                loc = "—"
            tools = ", ".join(_tool_name(t) for t in d.tools)
            lines.append(
                f"| {i} | {sev} | {cwe} | {title} | {loc} | {tools} |"
            )
        lines.append("")

    # --- Cross-tool detections ---
    multi_findings = [d for d in deduped if len(d.tools) > 1]
    if multi_findings:
        lines.append("## Cross-Tool Detection")
        lines.append("")
        lines.append(
            "These findings were independently detected by multiple "
            "scanners, increasing confidence they are true positives:"
        )
        lines.append("")
        for d in multi_findings:
            tools = ", ".join(_tool_name(t) for t in d.tools)
            title = d.canonical.title[:80]
            lines.append(f"- **{d.canonical.cwe}** {title} → {tools}")
        lines.append("")

    # --- Tool coverage ---
    tool_unique: Dict[str, int] = defaultdict(int)
    tool_shared: Dict[str, int] = defaultdict(int)
    for d in deduped:
        if len(d.tools) == 1:
            tool_unique[d.tools[0]] += 1
        else:
            for t in d.tools:
                tool_shared[t] += 1

    all_tools = sorted(set(tool_unique) | set(tool_shared))
    if all_tools:
        lines.append("## Tool Coverage")
        lines.append("")
        lines.append(
            "| Tool | Findings | Unique Detections | Shared Detections |"
        )
        lines.append(
            "|------|----------|-------------------|-------------------|"
        )
        for t in all_tools:
            u = tool_unique.get(t, 0)
            s = tool_shared.get(t, 0)
            lines.append(f"| {_tool_name(t)} | {u + s} | {u} | {s} |")
        lines.append("")

    lines.append("---")
    lines.append("*Generated by aggregate_findings.py*")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Output: JSON
# ---------------------------------------------------------------------------

def generate_json(
    deduped: List[DeduplicatedFinding],
    policy_result: Optional[dict],
    tool_stats: Dict[str, dict],
) -> str:
    return json.dumps({
        "policy": policy_result,
        "summary": {
            "total_raw":             sum(
                s.get("raw", 0) for s in tool_stats.values()
            ),
            "total_deduplicated":    len(deduped),
            "cross_tool_detections": sum(
                1 for d in deduped if len(d.tools) > 1
            ),
        },
        "findings": [
            {
                "severity":    d.canonical.severity,
                "cwe":         d.canonical.cwe,
                "title":       d.canonical.title,
                "message":     d.canonical.message,
                "file":        d.canonical.file,
                "line":        d.canonical.line,
                "uri":         d.canonical.uri,
                "detected_by": d.tools,
                "duplicates":  len(d.duplicates),
            }
            for d in deduped
        ],
        "tool_coverage": {
            scanner: {"raw_findings": info.get("raw", 0)}
            for scanner, info in tool_stats.items()
        },
    }, indent=2)


# ---------------------------------------------------------------------------
# Output: SARIF 2.1.0
# ---------------------------------------------------------------------------

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/"
    "Schemata/sarif-schema-2.1.0.json"
)
SARIF_TOOL_NAME = "evaluate_gate"
SARIF_INFO_URI = "https://github.com/adamtamenne/devsecops-pipeline-demo"

SEVERITY_TO_SARIF_LEVEL = {
    "critical":      "error",
    "high":          "error",
    "medium":        "warning",
    "low":           "note",
    "informational": "note",
}


def generate_sarif(
    deduped: List[DeduplicatedFinding],
    scanner: Optional[str] = None,
) -> str:
    """Render deduplicated findings as a SARIF 2.1.0 log.

    One run is emitted per pipeline stage, with tool.driver.name set to
    "evaluate_gate:<scanner>" so consumers can tell which stage produced
    each result. If *scanner* is given, only that stage's run is emitted
    (always, even when empty, so the log is never runless).
    """
    by_scanner: Dict[str, List[DeduplicatedFinding]] = defaultdict(list)
    for d in deduped:
        sc = TOOL_TO_SCANNER.get(d.canonical.tool, d.canonical.tool)
        by_scanner[sc].append(d)

    if scanner:
        scanners = [scanner]
    else:
        scanners = sorted(by_scanner) or ["all"]

    runs = []
    for sc in scanners:
        rules: List[dict] = []
        rule_index: Dict[str, int] = {}
        results: List[dict] = []

        for d in by_scanner.get(sc, []):
            f = d.canonical
            if f.rule_id not in rule_index:
                rule = {
                    "id": f.rule_id,
                    "shortDescription": {"text": f.title or f.rule_id},
                }
                tags = [t for t in (f.cwe, f.owasp) if t]
                if tags:
                    rule["properties"] = {"tags": tags}
                rule_index[f.rule_id] = len(rules)
                rules.append(rule)

            result = {
                "ruleId": f.rule_id,
                "ruleIndex": rule_index[f.rule_id],
                "level": SEVERITY_TO_SARIF_LEVEL.get(f.severity, "warning"),
                "message": {"text": f.message or f.title or f.rule_id},
                "properties": {
                    "severity": f.severity,
                    "detectedBy": d.tools,
                },
            }
            if f.file:
                phys = {"artifactLocation": {"uri": f.file}}
                if f.line:
                    phys["region"] = {"startLine": f.line}
                result["locations"] = [{"physicalLocation": phys}]
            elif f.uri:
                result["locations"] = [{
                    "logicalLocations": [{"fullyQualifiedName": f.uri}],
                }]
            results.append(result)

        runs.append({
            "tool": {
                "driver": {
                    "name": f"{SARIF_TOOL_NAME}:{sc}",
                    "informationUri": SARIF_INFO_URI,
                    "rules": rules,
                }
            },
            "results": results,
        })

    return json.dumps({
        "version": SARIF_VERSION,
        "$schema": SARIF_SCHEMA,
        "runs": runs,
    }, indent=2)


# ---------------------------------------------------------------------------
# SARIF file discovery
# ---------------------------------------------------------------------------

# Substrings mapped to scanner categories for auto-detection.
_SARIF_HINTS = {
    "semgrep":  "sast",
    "snyk":     "sca",
    "gitleaks": "secrets",
    "trivy":    "container",
    "zap":      "dast",
}


def discover_sarif(results_dir: str) -> Dict[str, str]:
    """Find SARIF files and map each to its scanner category."""
    found: Dict[str, str] = {}
    for p in sorted(Path(results_dir).rglob("*.sarif")):
        name = p.stem.lower()
        for hint, scanner in _SARIF_HINTS.items():
            if hint in name:
                found[scanner] = str(p)
                break
        else:
            # Fall back: use the filename itself as the scanner key
            found[name] = str(p)
    return found


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(
        description="Aggregate security findings from pipeline scanners"
    )
    ap.add_argument(
        "--results-dir", default="./results",
        help="Directory containing SARIF output files (searched recursively)",
    )
    ap.add_argument(
        "--policy", default="security-policy.yml",
        help="Path to security-policy.yml",
    )
    ap.add_argument(
        "--format", choices=("markdown", "json", "all"), default="all",
        help="Output format (default: all)",
    )
    ap.add_argument("--output-dir", default=".", help="Output directory")
    ap.add_argument("--markdown-out", help="Explicit markdown output path")
    ap.add_argument("--json-out", help="Explicit JSON output path")
    ap.add_argument(
        "--sarif-out",
        help="Also write findings as a SARIF 2.1.0 file to this path",
    )
    ap.add_argument(
        "--scanner",
        choices=("secrets", "sast", "sca", "container", "dast"),
        help="Limit SARIF output to one stage "
             "(driver name evaluate_gate:<scanner>)",
    )
    args = ap.parse_args()

    # --- Discover SARIF files ---
    sarif_map = discover_sarif(args.results_dir)
    if not sarif_map:
        print(f"No SARIF files found in {args.results_dir}", file=sys.stderr)
        sys.exit(1)

    print(f"Found {len(sarif_map)} SARIF file(s):", file=sys.stderr)
    for scanner, path in sarif_map.items():
        print(f"  {scanner}: {path}", file=sys.stderr)

    # --- Parse ---
    all_findings: List[Finding] = []
    tool_stats: Dict[str, dict] = {}

    for scanner, path in sarif_map.items():
        findings = parse_sarif(path)
        all_findings.extend(findings)

        display = _tool_name(findings[0].tool) if findings else scanner
        tool_stats[scanner] = {"display": display, "raw": len(findings)}
        print(f"  {display}: {len(findings)} findings", file=sys.stderr)

    # --- Deduplicate ---
    deduped = deduplicate(all_findings)
    multi = sum(1 for d in deduped if len(d.tools) > 1)
    print(
        f"\n{len(all_findings)} raw -> {len(deduped)} unique "
        f"({multi} cross-tool)",
        file=sys.stderr,
    )

    # --- Policy evaluation ---
    policy_result = evaluate_policy(deduped, args.policy)
    if policy_result:
        print(
            f"Policy: {policy_result['phase']} -> "
            f"Overall: {policy_result['overall']}",
            file=sys.stderr,
        )

    # --- Write outputs ---
    os.makedirs(args.output_dir, exist_ok=True)

    if args.format in ("markdown", "all"):
        md = generate_markdown(deduped, policy_result, tool_stats)
        md_path = args.markdown_out or os.path.join(
            args.output_dir, "security-report.md"
        )
        with open(md_path, "w") as fh:
            fh.write(md)
        print(f"\nMarkdown report: {md_path}", file=sys.stderr)

    if args.format in ("json", "all"):
        js = generate_json(deduped, policy_result, tool_stats)
        json_path = args.json_out or os.path.join(
            args.output_dir, "security-report.json"
        )
        with open(json_path, "w") as fh:
            fh.write(js)
        print(f"JSON report: {json_path}", file=sys.stderr)

    if args.sarif_out:
        sarif_dir = os.path.dirname(args.sarif_out)
        if sarif_dir:
            os.makedirs(sarif_dir, exist_ok=True)
        with open(args.sarif_out, "w") as fh:
            fh.write(generate_sarif(deduped, args.scanner))
        print(f"SARIF report: {args.sarif_out}", file=sys.stderr)

    # Exit 1 if the policy says FAIL
    if policy_result and policy_result["overall"] == "FAIL":
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
