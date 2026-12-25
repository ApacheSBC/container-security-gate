# Architecture and trust boundaries

```mermaid
flowchart TB
    A["Repository / PR"] --> B["Ephemeral GitHub runner"]
    R["Public image registry"] -->|Pull only; capture digest| B
    S["Official scanner archives"] -->|Verify SHA-256| B
    B --> T["Trivy vulnerability database"]
    B --> G["Grype vulnerability database"]
    T --> P["Python policy gate"]
    G --> P
    P --> O["Exit 0 / 1 / 2"]
    P --> J["JSON decision and digest"]
    J --> E["Actions artifacts"]
```

| Boundary | Risk | Demonstrated control |
|---|---|---|
| Repository to runner | Unsafe change or overprivileged token | Read-only contents permission; no persisted checkout credentials |
| Scanner distribution | Tampered scanner archive or action | Verified release digest and commit-pinned actions |
| Registry to runner | Mutable image tag | Pull once, record the repository digest and scan that digest locally |
| Scanner to policy engine | Missing, invalid or partial result | Schema checks, nonzero exit detection, execution timeout and fail-closed error status |
| Policy engine to CI | Mistaking policy rejection for a crash or vice versa | Separate exit states, unit tests and explicit live demo outcome verification |

## Decision model

The gate counts distinct advisory/package/version records. If scanners assign different severities to the same record, the higher severity wins. For example, two distinct HIGH findings across different scanners count as two, not one. Matching records retain both scanners' sources and fixes. Advisory aliases, package source/architecture and reachability are not fully resolved.

The test images are scanned, not executed. The workflow does not publish images, allocate cloud infrastructure or deploy services.
