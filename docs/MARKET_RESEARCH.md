# Market Research — baysoz-throttlegate

Baysöz Labs <baysozlabs@proton.me>

## Method

We examined `/home/runner/work/_temp/existing-repos.json` (130+ prior Baysöz Labs detectors) and mined live GitHub via `gh search repos` / `gh search issues` for rate-limit bypass, brute-force testing, SSRF/desync tooling and guard misconfiguration reports. Existing Baysöz Labs work covers authorization matrices, JWT/JOSE, HTTP/2 desync, SSRF parsers, CORS/cookies, GraphQL cost, OIDC and MCP contracts. **No shipped project models rate-limit key derivation, distributed counter drift or brute-force response enumeration as a deterministic offline oracle.**

## Ecosystem evidence

- `gh search repos "rate limit bypass tester"` returned only small, network-active scripts (≤4 stars) such as `Robertmwatua/rate-limit-bypass-tester`. These require a live target, have no deterministic replay model and emit no machine-readable CI gate.
- Commercial/DAST scanners report a missing rate limit as one boolean; they do not explain *why* the guard key was bypassed (alias normalization, IPv4-mapped address, `X-Forwarded-For` from an untrusted peer, sticky-node drift).
- Issue mining around forwarded-header trust and parser differentials shows recurring confusion over rightmost-untrusted selection, duplicate headers and `::ffff:` forms — exactly the classes encoded here as `TG-IP-*` rules.
- 2026-2027 threat models for agentic endpoints and OTP login flows require bounded, offline, reproducible red-team evidence that can run in CI without contacting production.

## Gap and differentiation

| Need | Existing tooling | `baysoz-throttlegate` |
| --- | --- | --- |
| Offline replay of captured guard behavior | Absent | Scenario JSON with peer, headers, account, credential, timestamps |
| Canonical identity differential | Absent | Uniform NFC/casefold/alias + IP canonicalization with witness keys |
| Distributed limiter drift | Absent | Node-local counters, sync modes, TTL/window mismatch detection |
| Race-window detection | Absent | `check_then_increment` atomicity rule with burst witness |
| CI enforcement | Ad-hoc | SARIF 2.1.0 with `security-severity`, CWE and stable rule IDs |
| Adversarial corpus | Network fuzzers only | Bounded offline `forge` plan with expected canonical identity |

## Decision

Build a Python 3.13+ `uv`-managed CLI/library, zero services, zero local models, standard-library core. Target `appsec-redteam` users who need deterministic, attributable evidence for rate-limit and brute-force guard regressions.

Baysöz Labs <baysozlabs@proton.me>
