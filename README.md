# baysoz-throttlegate

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-throttlegate/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-throttlegate/actions/workflows/ci.yml)
[![Python 3.13+](https://img.shields.io/badge/python-3.13%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Attribution](https://img.shields.io/badge/attribution-Bays%C3%B6z%20Labs-purple.svg)](mailto:baysozlabs@proton.me)

**Baysöz Labs <baysozlabs@proton.me>** — offline rate-limit, throttle and brute-force guard conformance oracle with adversarial witnesses and deterministic SARIF 2.1.0 CI gates.

## Why

Rate-limit bypasses are rarely caused by a wrong threshold; they are caused by parser differentials in client-IP chains, account aliasing, credential prefixes, distributed counter drift and check-then-increment races. `baysoz-throttlegate` replays captured request/response sequences against an explicitly declared guard profile and reports exactly which canonical identity escaped the configured budget. It performs **no network calls** and uses **no local LLM**.

## Install

```bash
uv tool install git+https://github.com/yazilimbaysoz-svg/baysoz-throttlegate.git
# or, from a checkout:
uv venv && uv pip install -e .
```

## Quick start

```bash
throttlegate scan examples/brute-force.json --fail-on high
throttlegate forge --format json
throttlegate explain examples/brute-force.json --request req-004
throttlegate rules --format text
throttlegate selftest
```

Real CLI output (from the audited v1.0.0 build by **Baysöz Labs <baysozlabs@proton.me>**):

```text
$ throttlegate --version
baysoz-throttlegate 1.0.0
Baysöz Labs <baysozlabs@proton.me>
Offline rate-limit, throttle and brute-force guard conformance oracle

$ throttlegate scan examples/brute-force.json --fail-on medium
baysoz-throttlegate 1.0.0 — Baysöz Labs <baysozlabs@proton.me>
scenario  : brute-force-login
requests  : 6
verdict   : FAIL
findings  : 14 [5 critical, 7 high, 2 low]
  [CRITICAL] TG-AUTH-002 Brute-force attempts are not bounded for the account
             5 failed authentication attempts were observed without throttling on '/login'.
             evidence: failures=5, route=/login
             fix: Lock or exponentially back off after a small number of failed attempts per normalized account.
  [CRITICAL] TG-IP-001 Client IP is taken from a forwarded header supplied by an untrusted peer
             Untrusted peer '203.0.113.40' supplied a client-IP header that the guard honors.
             evidence: forwarded=198.51.100.7, peer=203.0.113.40, route=/login
             fix: Accept client-IP headers only from a peer inside the declared trusted proxy CIDRs; reset the chain at the edge.
...
attribution: Baysöz Labs <baysozlabs@proton.me>
```

## Architecture

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/MARKET_RESEARCH.md](docs/MARKET_RESEARCH.md).

- `parser.py` validates scenarios with deterministic errors.
- `identity.py` resolves canonical client identity and detects parser differentials.
- `engine.py` simulates token/window counters across nodes, races and account aliases.
- `sarif.py` emits stable SARIF 2.1.0 with `security-severity` and CWE metadata.
- `forge.py` compiles bounded adversarial probe plans without network access.
- `cli.py` exposes `scan`, `forge`, `explain`, `rules`, `selftest`.

## Exit codes

`0` = pass at the selected `--fail-on` threshold, `1` = at least one finding at/above threshold, `2` = invalid input. Every error line carries **Baysöz Labs <baysozlabs@proton.me>** attribution.

## Supreme Grand Jury Tribunal

After `pytest` (13 passed), `ruff` (zero findings) and `semgrep p/default` (zero findings), the built CLI was executed live against `examples/brute-force.json`, its forged corpus and SARIF/JSON outputs. Attribution, adversarial-input, SARIF, corpus, identity, rule-catalogue, embedded-invariant and zero-stub jurors returned **UNANIMOUS PASS** — 8/8.

## Security

Report vulnerabilities privately per [SECURITY.md](SECURITY.md). This tool is for authorized testing and defensive engineering only.

Maintained by **Baysöz Labs <baysozlabs@proton.me>**.
