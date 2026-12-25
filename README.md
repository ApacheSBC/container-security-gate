# Container Image Security Policy Gate

A DevSecOps portfolio demonstration of enforcing container vulnerability policies with two independent scanners: Trivy and Grype. A Python gate normalises their results, applies thresholds and produces a machine-readable audit report.

[GitHub Actions evidence](https://github.com/ApacheSBC/container-security-gate/actions) · [Security policy](SECURITY.md) · [Architecture and evidence guide](docs/architecture.md)

## Scenario

A fictional engineering team wants to prevent vulnerable Docker images from progressing through its release pipeline. A scan alone is not a quality gate: the policy must reject unacceptable findings, and scanner failure must never be treated as a clean result.

```mermaid
flowchart LR
    I["Local Docker image (digest recorded)"] --> T["Trivy"]
    I --> G["Grype"]
    T --> N["Validate and combine results"]
    G --> N
    N --> P{"Within policy?"}
    N --> R["JSON audit report"]
    P -->|Yes| A["Exit 0: pass"]
    P -->|No| B["Exit 1: reject"]
    N -->|Scanner error| E["Exit 2: fail closed"]
```

## Security policy

- Default: zero HIGH or CRITICAL findings.
- Findings are combined by advisory ID, package name and installed version, keeping the highest severity and both scanners' evidence. Distinct findings from either scanner count toward the threshold.
- Explicit thresholds can be configured; `--allow-high` disables the HIGH threshold, not the CRITICAL threshold.
- Unavailable scanners, timeouts, nonzero scanner exit codes, malformed JSON or missing required report structures return an error, never a successful security decision.
- Lower/unknown severities are outside this demo's blocking policy. Advisory aliases and cross-ecosystem package identity are not fully resolved; counts represent records, not unique exploitable vulnerabilities.

| Exit code | Meaning |
|---|---|
| 0 | Policy passed |
| 1 | Valid scans, policy rejected |
| 2 | Scanner/report/argument error |

## Run the gate

Prerequisites: Python 3.10+, Docker, Trivy and Grype. No cloud account is required. On Linux x86_64 the checksum-pinned installation script is provided; on other platforms use the official [Trivy](https://github.com/aquasecurity/trivy/releases) and [Grype](https://github.com/anchore/grype/releases) distributions.

```bash
git clone https://github.com/ApacheSBC/container-security-gate.git
cd container-security-gate
bash scripts/install-scanners.sh
export PATH="$HOME/.local/bin:$PATH"

python -m unittest discover -s tests -v
docker pull python:3.13-slim
python scripts/policy_gate.py python:3.13-slim --output-json results/report.json
```

The example may exit 1 if current vulnerability data exceeds the strict threshold; that is an expected security decision. For reproducible evidence, use the pulled image's immutable digest rather than a mutable tag.

Consumer CI must run the CLI directly and respect the nonzero exit code. This lab's own demonstration workflow deliberately checks both policy rejection and valid observation outcomes; it does not deploy or run the scanned containers.

## CI verification

| Job | Purpose |
|---|---|
| Policy tests | Deterministic pass, reject, deduplication, threshold and scanner-error unit tests using clearly labelled synthetic input |
| Vulnerable image | Pull `python:3.6-slim`, scan its digest with both scanners and require a verified policy rejection |
| Reference image | Pull `python:3.13-slim`, scan its digest with the same strict policy and verify/report its actual pass or rejection |
| Evidence | Upload JSON decisions and image digests for 30 days, including rejected scans |

The reference image is **not** pre-labelled clean: vulnerabilities, tags and scanner databases change. A successful demonstration workflow means its expected behaviour was verified, not that every scanned image was safe.

Prior [workflow history](https://github.com/ApacheSBC/container-security-gate/actions/runs/25756055917) is retained; the original README's point-in-time vulnerability counts are not presented as current findings. See [the remediation record](docs/evidence.md) for what changed.

## Scope

This is a fictional security lab, not a production release pipeline or customer engagement. Scanning is limited to known demo images or images supplied by the user. No image is started, pushed or deployed. Security scans do not replace runtime security, provenance signing or manual vulnerability triage. No branch protection or required-check settings are established by this workflow alone.
