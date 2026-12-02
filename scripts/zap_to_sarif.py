#!/usr/bin/env python3
"""
Convert a ZAP JSON report (zap-baseline.py -J) to SARIF 2.1.0.

ZAP's baseline scan has no native SARIF output, so the DAST stage runs this
after the scan so aggregate_findings.py can pick up ZAP results alongside
the other scanners.

Usage:
    python zap_to_sarif.py report_json.json zap-results.sarif

Output shape (what aggregate_findings.py relies on):
  - tool.driver.name is "ZAP"                → mapped to the "dast" scanner
  - one rule per ZAP alert type, CWE in properties.tags (e.g. "CWE-79")
                                             → enables DAST/SAST deduplication
  - one result per alert type (not per URL), level from ZAP riskcode
  - locations are logicalLocations holding the URL path, with no file
                                             → treated as a runtime finding

Standard library only, so it runs on a stock runner without pip install.
"""

import html
import json
import re
import sys
from urllib.parse import urlparse

# ZAP riskcode → SARIF level. aggregate_findings.py maps these back to
# high / medium / low / informational.
RISK_TO_LEVEL = {"3": "error", "2": "warning", "1": "note", "0": "none"}

_TAG_RE = re.compile(r"<[^>]+>")


def _clean(text):
    """Strip the HTML markup ZAP puts in desc/solution fields."""
    return html.unescape(_TAG_RE.sub(" ", text or "")).strip()


def _cwe_tag(cweid):
    """ZAP uses -1 or 0 for 'no CWE'."""
    try:
        n = int(cweid)
    except (TypeError, ValueError):
        return None
    return f"CWE-{n}" if n > 0 else None


def convert(zap_report):
    """Return a SARIF 2.1.0 dict for a parsed ZAP JSON report."""
    rules = {}
    results = []

    for site in zap_report.get("site", []):
        for alert in site.get("alerts", []):
            rule_id = str(alert.get("alertRef") or alert.get("pluginid", "unknown"))
            name = alert.get("name") or alert.get("alert") or rule_id
            level = RISK_TO_LEVEL.get(str(alert.get("riskcode", "0")), "none")
            cwe = _cwe_tag(alert.get("cweid"))

            if rule_id not in rules:
                rule = {
                    "id": rule_id,
                    "name": name,
                    "shortDescription": {"text": name},
                    "fullDescription": {"text": _clean(alert.get("desc")) or name},
                    "help": {"text": _clean(alert.get("solution")) or name},
                    "defaultConfiguration": {"level": level},
                    "properties": {"tags": ["security", "dast"] + ([cwe] if cwe else [])},
                }
                rules[rule_id] = rule

            # One logical location per distinct method + path.
            locations, seen = [], set()
            for inst in alert.get("instances", []):
                path = urlparse(inst.get("uri", "")).path or "/"
                method = inst.get("method", "")
                if (method, path) in seen:
                    continue
                seen.add((method, path))
                locations.append({
                    "logicalLocations": [{
                        "fullyQualifiedName": path,
                        "kind": "resource",
                    }]
                })

            count = alert.get("count") or len(alert.get("instances", [])) or 1
            results.append({
                "ruleId": rule_id,
                "level": level,
                "message": {
                    "text": f"{name} ({count} instance(s) on {site.get('@name', 'target')})"
                },
                "locations": locations,
            })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "ZAP",
                    "informationUri": "https://www.zaproxy.org/",
                    "version": str(zap_report.get("@version", "")),
                    "rules": list(rules.values()),
                }
            },
            "results": results,
        }],
    }


def main(argv):
    if len(argv) != 3:
        print(f"usage: {argv[0]} <zap-report.json> <output.sarif>", file=sys.stderr)
        return 2
    src, dst = argv[1], argv[2]
    try:
        with open(src, encoding="utf-8") as fh:
            report = json.load(fh)
    except FileNotFoundError:
        print(f"ZAP report not found: {src} (did the scan run?)", file=sys.stderr)
        return 1

    sarif = convert(report)
    with open(dst, "w", encoding="utf-8") as fh:
        json.dump(sarif, fh, indent=2)
    print(f"Wrote {len(sarif['runs'][0]['results'])} result(s) to {dst}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
