#!/usr/bin/env python3
"""Verify the live demo outcome without confusing scanner errors with rejections."""
import argparse
import json
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("expected", choices=["rejected", "observe"])
    parser.add_argument("exit_code", type=int)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    report = json.loads(args.report.read_text())
    outcome = report.get("outcome")
    passed = report.get("passed")
    violations = report.get("violations")
    if not isinstance(violations, list):
        raise SystemExit("Missing policy evidence (scanner failure or malformed report)")
    if args.exit_code == 1 and outcome == "rejected" and passed is False and violations:
        print("Verified actual policy rejection:", "; ".join(violations))
        return
    if args.expected == "observe" and args.exit_code == 0 and outcome == "passed" and passed is True and not violations:
        print("Verified policy pass for observed image")
        return
    raise SystemExit(f"Unexpected result: expected {args.expected}, exit {args.exit_code}, outcome {outcome}")


if __name__ == "__main__":
    main()
