import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import policy_gate as gate


def finding(tool, ident="CVE-TEST-1", severity="HIGH", package="pkg", version="1"):
    return gate.record(tool, ident, severity, package, version, None)


class PolicyTests(unittest.TestCase):
    def test_empty_reports_pass_strict_policy(self):
        report = gate.evaluate_policy([], [])
        self.assertTrue(report["passed"])
        self.assertEqual(report["outcome"], "passed")

    def test_high_rejected_by_default(self):
        report = gate.evaluate_policy([finding("trivy")], [])
        self.assertFalse(report["passed"])
        self.assertEqual(report["outcome"], "rejected")

    def test_critical_rejected_even_when_high_allowed(self):
        report = gate.evaluate_policy([], [finding("grype", severity="CRITICAL")], allow_high=True)
        self.assertFalse(report["passed"])

    def test_disjoint_findings_are_union_not_max(self):
        report = gate.evaluate_policy([finding("trivy")], [finding("grype", "CVE-TEST-2")], max_high=1)
        self.assertEqual(report["summary"]["combined"]["HIGH"], 2)
        self.assertFalse(report["passed"])

    def test_duplicates_keep_both_sources_and_highest_severity(self):
        report = gate.evaluate_policy([finding("trivy")], [finding("grype", severity="CRITICAL")])
        self.assertEqual(report["summary"]["combined"], {"HIGH": 0, "CRITICAL": 1})
        self.assertEqual(set(report["findings"][0]["sources"]), {"trivy", "grype"})

    def test_same_id_in_two_packages_is_not_dropped(self):
        report = gate.evaluate_policy([finding("trivy")], [finding("grype", package="other")])
        self.assertEqual(report["summary"]["combined"]["HIGH"], 2)
        self.assertEqual(report["summary"]["unique_advisory_ids"], 1)

    def test_equal_limit_passes_and_allow_high_is_explicit(self):
        self.assertTrue(gate.evaluate_policy([finding("trivy")], [], max_high=1)["passed"])
        self.assertTrue(gate.evaluate_policy([finding("trivy")], [], allow_high=True)["passed"])

    def test_invalid_threshold_rejected(self):
        with self.assertRaises(ValueError):
            gate.evaluate_policy([], [], max_high=-1)

    def test_parser_trivy_valid_empty_target(self):
        self.assertEqual(gate.parse_trivy({"Results": [{"Target": "os"}]}), [])

    def test_parser_trivy_requires_scan_targets(self):
        for data in ({}, {"Results": []}, {"Results": "invalid"}):
            with self.subTest(data=data), self.assertRaises(gate.ScanError):
                gate.parse_trivy(data)

    def test_parser_trivy_realistic_structure(self):
        result = gate.parse_trivy({"Results": [{"Vulnerabilities": [{
            "VulnerabilityID": "CVE-TEST-1", "Severity": "HIGH",
            "PkgName": "pkg", "InstalledVersion": "1", "FixedVersion": "2",
        }]}]})
        self.assertEqual(result[0]["fixed"], "2")

    def test_parser_grype_valid_empty_matches(self):
        self.assertEqual(gate.parse_grype({"matches": []}), [])

    def test_parser_grype_requires_matches_and_identity(self):
        for data in ({}, {"matches": [{}]}, {"matches": [{"vulnerability": {}, "artifact": {}}]}):
            with self.subTest(data=data), self.assertRaises(gate.ScanError):
                gate.parse_grype(data)

    def test_parser_grype_realistic_structure(self):
        result = gate.parse_grype({"matches": [{
            "vulnerability": {"id": "CVE-TEST-1", "severity": "Critical", "fix": {"versions": ["2"]}},
            "artifact": {"name": "pkg", "version": "1"},
        }]})
        self.assertEqual(result[0]["severity"], "CRITICAL")

    @patch("scripts.policy_gate.subprocess.run")
    def test_scanner_nonzero_even_with_valid_json_is_error(self, run):
        run.return_value = subprocess.CompletedProcess([], 1, '{"matches":[]}', "")
        with self.assertRaises(gate.ScanError):
            gate.scan_json("Grype", ["grype"])

    @patch("scripts.policy_gate.subprocess.run")
    def test_scanner_invalid_json_is_error(self, run):
        run.return_value = subprocess.CompletedProcess([], 0, "not json", "")
        with self.assertRaises(gate.ScanError):
            gate.scan_json("Trivy", ["trivy"])

    @patch("scripts.policy_gate.subprocess.run")
    def test_scanner_timeout_is_error(self, run):
        run.side_effect = subprocess.TimeoutExpired("trivy", 600)
        with self.assertRaises(gate.ScanError):
            gate.scan_json("Trivy", ["trivy"])

    @patch("scripts.policy_gate.run_grype", return_value=[])
    @patch("scripts.policy_gate.run_trivy", return_value=[])
    def test_cli_writes_pass_report(self, trivy, grype):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "nested" / "report.json"
            self.assertEqual(gate.main(["image:tag", "--output-json", str(report)]), 0)
            self.assertTrue(json.loads(report.read_text())["passed"])

    @patch("scripts.policy_gate.run_grype", return_value=[])
    @patch("scripts.policy_gate.run_trivy", return_value=[finding("trivy")])
    def test_cli_writes_rejection_report(self, trivy, grype):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "report.json"
            self.assertEqual(gate.main(["image:tag", "--output-json", str(report)]), 1)
            self.assertEqual(json.loads(report.read_text())["outcome"], "rejected")

    @patch("scripts.policy_gate.run_trivy", side_effect=gate.ScanError("unavailable"))
    def test_cli_writes_error_report_and_exit_two(self, trivy):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "report.json"
            self.assertEqual(gate.main(["image:tag", "--output-json", str(report)]), 2)
            self.assertEqual(json.loads(report.read_text())["outcome"], "error")

    def test_live_verifier_rejects_unexpected_pass_error_and_fake_rejection(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "report.json"
            for rc, data in [
                (0, {"outcome": "passed", "passed": True, "violations": []}),
                (2, {"outcome": "error", "passed": False}),
                (1, {"outcome": "rejected", "passed": False, "violations": []}),
            ]:
                report.write_text(json.dumps(data))
                result = subprocess.run(
                    ["python3", "scripts/verify_demo.py", "rejected", str(rc), str(report)],
                    capture_output=True,
                )
                self.assertNotEqual(result.returncode, 0)

    def test_live_verifier_accepts_genuine_rejection_and_reference_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "report.json"
            for expected, rc, data in [
                ("rejected", 1, {"outcome": "rejected", "passed": False, "violations": ["HIGH: 1 exceeds 0"]}),
                ("observe", 0, {"outcome": "passed", "passed": True, "violations": []}),
            ]:
                report.write_text(json.dumps(data))
                result = subprocess.run(
                    ["python3", "scripts/verify_demo.py", expected, str(rc), str(report)],
                    capture_output=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
