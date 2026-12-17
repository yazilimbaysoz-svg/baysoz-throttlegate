# Security Policy — baysoz-throttlegate

Baysöz Labs <baysozlabs@proton.me>

## Scope

This project is an offline analysis tool for authorized red-team and defensive engineering. It never contacts a target and never stores credentials beyond in-memory scenario data.

## Reporting

Report vulnerabilities privately to **baysozlabs@proton.me** with a reproduction scenario JSON, affected version and impact statement. Do not open public issues for unpatched vulnerabilities.

## Supported versions

| Version | Supported |
| --- | --- |
| 1.x | Yes |

## Security design

- No network, shell or model inference dependencies.
- Credentials are hashed with SHA-256 before inclusion in evidence; raw keys are never printed.
- Strict input validation rejects malformed or oversized scenario fields.
- SARIF output includes CWE and `security-severity` for automated triage.

Maintained by Baysöz Labs <baysozlabs@proton.me>.
