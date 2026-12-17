# Architecture — baysoz-throttlegate

Baysöz Labs <baysozlabs@proton.me>

## Design principles

1. **Determinism.** Every finding depends only on the scenario document and rule catalogue; no clock, network, randomness or model inference.
2. **Explicit trust.** The guard profile declares trusted proxy CIDRs, forwarded-header names, chain selection policy and normalization modes. Nothing is inferred from the environment.
3. **Identity first.** A guard is only as strong as its key. `identity.py` reduces each request to a canonical IP/account/credential triple and flags representation differentials.
4. **Evidence over verdict.** Each finding carries rule ID, severity, CWE, request IDs, evidence map and remediation text.
5. **CI-native.** SARIF 2.1.0 output, stable rule IDs, `security-severity`, `--fail-on` threshold and quiet mode.

## Data flow

```text
scenario JSON
  -> parser.py (strict validation, InputError with attribution)
  -> identity.py (canonical IP, account alias, credential hash, spoof detection)
  -> engine.py
       |- TG-IP-* / TG-KEY-* identity differential checks
       |- simulate fixed/sliding/token/leaky windows across N nodes
       |- TG-LIMIT-* threshold, drift, race and TTL checks
       |- TG-RESP-* rate-limit header and Retry-After checks
       `- TG-AUTH-* enumeration and brute-force checks
  -> cli.py (text | json | sarif)
  -> sarif.py (SARIF 2.1.0 with Baysöz Labs driver metadata)
```

## Module map

| Module | Responsibility |
| --- | --- |
| `attribution.py` | Product identity and contact constants |
| `models.py` | Immutable `Guard`, `Limit`, `Request`, `Response`, `Scenario`, `Finding` |
| `rules.py` | 16 deterministic rules with severity, CWE and remediation |
| `parser.py` | Strict JSON validation and sensitive-route classification |
| `identity.py` | IP/account canonicalization and parser-differential witnesses |
| `engine.py` | Counter simulation, auth enumeration and response conformance |
| `forge.py` | Bounded adversarial probe compilation |
| `sarif.py` | SARIF 2.1.0 serializer |
| `selftest.py` | Embedded release invariants for the Tribunal gate |
| `cli.py` | `scan`, `forge`, `explain`, `rules`, `selftest` commands |

## Invariants

- No module imports `requests`, `httpx`, `socket`, `subprocess` or any LLM client.
- `guard.honor_untrusted_forwarded=true` with a non-trusted peer is always `TG-IP-001`.
- `::ffff:a.b.c.d` canonicalizes to `a.b.c.d`; `User.Name+tag@Example.COM` canonicalizes to `username@example.com` under alias mode.
- Node count, sync mode and TTL are simulated independently of wall-clock time.
- Every CLI error and every SARIF run attributes Baysöz Labs <baysozlabs@proton.me>.

Baysöz Labs <baysozlabs@proton.me>
