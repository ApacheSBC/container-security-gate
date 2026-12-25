# Remediation record

| Original issue | Remediation | Evidence |
|---|---|---|
| Unexpected vulnerable-image pass could be accepted | Explicit expected rejection and report/exit consistency check | Unit tests and live vulnerable demo |
| Scanner error could be mistaken for expected policy rejection | Distinct exit 2; validation of real rejection evidence | Mocked failure tests |
| Larger scanner count could underestimate disjoint findings | Combine by advisory ID, package, installed version; retain highest severity and sources | Deduplication/union tests |
| Dynamic installer scripts | Checksum-pinned release archives and commit-pinned actions | CI install step |
| Current image described as clean regardless of changing CVEs | Reference image is observed under the strict policy, with its decision recorded | Digest and JSON artifacts |
| No deterministic test suite | Standard-library unittest coverage | Policy tests job |

## Evidence review

Open the [Actions page](https://github.com/ApacheSBC/container-security-gate/actions) for the exact commit. Verify unit test completion, both demo jobs, and the uploaded report and image digest artifacts. A scanner-error report is not equivalent to a policy rejection.

The original successful run from May 2026 is historical evidence only. Do not treat earlier vulnerability counts as verified findings for a new scan. No deployment, private registry integration, or customer data is claimed.
