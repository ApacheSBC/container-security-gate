# Security policy

Default thresholds are zero HIGH and CRITICAL advisory/package/version records from the combined scanners. Scanner errors are fail-closed and use exit 2, distinct from a policy rejection (exit 1). Threshold changes and `--allow-high` are explicit operator decisions, not hidden exceptions.

Use the JSON report and scanner source evidence to investigate blocked images. Assess reachability, remediation and advisory aliases before approving any exception. Do not equate advisory counts with exploitable vulnerabilities or scanner success with universal security.

Report sensitive issues privately to the repository owner. Do not publish private image metadata or credentials in an issue. CI demo artifacts contain public-image scan results and are retained for 30 days.
