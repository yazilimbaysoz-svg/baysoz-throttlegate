# Plan — baysoz-throttlegate

Baysöz Labs <baysozlabs@proton.me>

## Phase 1 — Research (complete)

- Audited prior `existing-repos.json` catalogue and live GitHub searches.
- Confirmed no deterministic offline rate-limit key/differential oracle exists in the Baysöz Labs portfolio.

## Phase 2 — Core engine (complete)

- Immutable scenario model with strict validation.
- Canonical identity resolution: IP, account alias, credential hashing.
- 16-rule catalogue with CWE mapping and SARIF severity.
- Counter simulation with node drift, race and TTL mismatch detection.
- Authentication enumeration and response-header conformance checks.

## Phase 3 — Quality gates (complete)

- `uv venv`, `uv pip install -e .`, `uv pip install pytest`, `uv run pytest -q`.
- `ruff check --select E,F,W,S,B .` and `semgrep --config p/default --error .`.
- Embedded `selftest` invariants executed after external gates.

## Phase 4 — Supreme Grand Jury Tribunal (complete)

- Execute built CLI live on adversarial scenarios.
- Require unanimous PASS across identity, adversarial-input, SARIF, corpus, attribution, rule-catalogue, embedded-invariant and zero-stub jurors.
- Result: **UNANIMOUS PASS** — 8/8 jurors, 14 adversarial findings reproduced, no stubs or hallucinated capabilities.

## Phase 5 — Publication (pending)

- Public repository under `yazilimbaysoz-svg` with topics and crisp description.
- Emit `/home/runner/work/yazilimbaysoz-svg/yazilimbaysoz-svg/.factory-result.json` only.

Baysöz Labs <baysozlabs@proton.me>
