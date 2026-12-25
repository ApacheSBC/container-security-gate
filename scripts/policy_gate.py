#!/usr/bin/env python3
"""Evaluate locally available container images against Trivy and Grype findings."""
import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

SEVERITY = {"HIGH": 1, "CRITICAL": 2}
VALID_SEVERITIES = {"UNKNOWN", "NEGLIGIBLE", "LOW", "MEDIUM", "HIGH", "CRITICAL"}


class ScanError(Exception):
    """Scanner execution or output could not be trusted."""


def nonnegative(value):
    number = int(value)
    if number < 0:
        raise argparse.ArgumentTypeError("threshold must be non-negative")
    return number


def image_reference(value):
    if not value or value.startswith("-") or any(c.isspace() for c in value):
        raise argparse.ArgumentTypeError("specify a Docker image name, ID or digest")
    return value


def scan_json(tool, argv):
    try:
        # Without a scanner-specific severity failure flag, only exit 0 is success.
        result = subprocess.run(argv, capture_output=True, text=True, timeout=600)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ScanError(f"{tool} execution failed: {type(exc).__name__}") from exc
    if result.returncode != 0:
        raise ScanError(f"{tool} exited {result.returncode}; inspect scanner availability")
    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise ScanError(f"{tool} returned invalid JSON") from exc
    if not isinstance(data, dict):
        raise ScanError(f"{tool} returned an invalid report object")
    return data


def required_list(value, field):
    if not isinstance(value, list):
        raise ScanError(f"Missing or invalid {field} array")
    return value


def record(tool, vulnerability_id, severity, package, version, fixed):
    values = (vulnerability_id, severity, package, version)
    if not all(isinstance(v, str) and v.strip() for v in values):
        raise ScanError(f"{tool} finding missing required identity or severity")
    severity = severity.upper()
    if severity not in VALID_SEVERITIES:
        raise ScanError(f"{tool} returned unexpected severity: {severity}")
    if severity not in SEVERITY:
        return None
    return {
        "tool": tool,
        "id": vulnerability_id.upper(),
        "severity": severity,
        "package": package,
        "installed": version,
        "fixed": fixed,
    }


def parse_trivy(data):
    results = required_list(data.get("Results"), "Trivy Results")
    if not results:
        raise ScanError("Trivy returned no scan targets; coverage is unverified")
    findings = []
    for resource in results:
        if not isinstance(resource, dict):
            raise ScanError("Invalid Trivy scan target")
        values = resource.get("Vulnerabilities")
        if values is None:
            continue  # Valid target with no reported vulnerabilities.
        for item in required_list(values, "Trivy Vulnerabilities"):
            if not isinstance(item, dict):
                raise ScanError("Invalid Trivy finding")
            finding = record("trivy", item.get("VulnerabilityID"), item.get("Severity"),
                             item.get("PkgName"), item.get("InstalledVersion"),
                             item.get("FixedVersion") or None)
            if finding:
                findings.append(finding)
    return findings


def parse_grype(data):
    findings = []
    for match in required_list(data.get("matches"), "Grype matches"):
        if not isinstance(match, dict):
            raise ScanError("Invalid Grype match")
        vuln, artifact = match.get("vulnerability"), match.get("artifact")
        if not isinstance(vuln, dict) or not isinstance(artifact, dict):
            raise ScanError("Grype match missing vulnerability or artifact")
        fix = vuln.get("fix") or {}
        if not isinstance(fix, dict):
            raise ScanError("Invalid Grype fix metadata")
        finding = record("grype", vuln.get("id"), vuln.get("severity"),
                         artifact.get("name"), artifact.get("version"),
                         fix.get("versions") or None)
        if finding:
            findings.append(finding)
    return findings


def run_trivy(image):
    return parse_trivy(scan_json("Trivy", [
        "trivy", "image", "--image-src", "docker", "--scanners", "vuln",
        "--severity", "HIGH,CRITICAL", "--exit-code", "0", "--format", "json",
        "--quiet", image,
    ]))


def run_grype(image):
    return parse_grype(scan_json("Grype", [
        "grype", f"docker:{image}", "--output", "json", "--quiet",
    ]))


def key(finding):
    return (finding["id"], finding["package"], finding["installed"])


def combine(findings):
    """Merge matching advisory/package/version records, retaining source evidence."""
    records = {}
    for item in findings:
        identity = key(item)
        entry = records.setdefault(identity, {
            "id": item["id"], "package": item["package"], "installed": item["installed"],
            "severity": item["severity"], "sources": {},
        })
        if SEVERITY[item["severity"]] > SEVERITY[entry["severity"]]:
            entry["severity"] = item["severity"]
        evidence = {"severity": item["severity"], "fixed": item["fixed"]}
        source = entry["sources"].setdefault(item["tool"], [])
        if evidence not in source:
            source.append(evidence)
    return sorted(records.values(), key=lambda x: (-SEVERITY[x["severity"]], key(x)))


def counts(records):
    return {s: sum(r["severity"] == s for r in records) for s in SEVERITY}


def evaluate_policy(trivy, grype, max_critical=0, max_high=0, allow_high=False):
    if max_critical < 0 or max_high < 0:
        raise ValueError("thresholds must be non-negative")
    merged = combine(trivy + grype)
    total = counts(merged)
    violations = []
    if total["CRITICAL"] > max_critical:
        violations.append(f"CRITICAL: {total['CRITICAL']} exceeds {max_critical}")
    if not allow_high and total["HIGH"] > max_high:
        violations.append(f"HIGH: {total['HIGH']} exceeds {max_high}")
    return {
        "policy": {"max_critical": max_critical, "max_high": max_high, "allow_high": allow_high},
        "summary": {"trivy": counts(combine(trivy)), "grype": counts(combine(grype)),
                    "combined": total, "unique_advisory_ids": len({r["id"] for r in merged})},
        "violations": violations, "passed": not violations,
        "outcome": "rejected" if violations else "passed", "findings": merged,
    }


def write_report(path, report):
    if path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=image_reference, help="Local Docker image to scan")
    parser.add_argument("--max-critical", type=nonnegative, default=0)
    parser.add_argument("--max-high", type=nonnegative, default=0)
    parser.add_argument("--allow-high", action="store_true", help="Disable HIGH threshold (explicit exception)")
    parser.add_argument("--output-json", metavar="FILE", help="Write structured audit report")
    args = parser.parse_args(argv)
    context = {"image": args.image, "timestamp": datetime.now(timezone.utc).isoformat()}
    try:
        report = evaluate_policy(run_trivy(args.image), run_grype(args.image),
                                 args.max_critical, args.max_high, args.allow_high)
        report.update(context)
        write_report(args.output_json, report)
    except (ScanError, OSError) as exc:
        reason = str(exc)
        error_report = {**context, "outcome": "error", "passed": False, "error": reason}
        try:
            write_report(args.output_json, error_report)
        except OSError:
            pass
        print(f"SCAN ERROR: {reason}", file=sys.stderr)
        return 2
    print(json.dumps({k: report[k] for k in ("image", "outcome", "summary", "violations")}, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
