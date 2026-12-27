# Changelog — Baysöz Labs <baysozlabs@proton.me>

## [1.0.0] — 2026-12-27
- Initial production release of `baysoz-profcanon` by Baysöz Labs <baysozlabs@proton.me>.
- Dependency-free bounded proto2 decoder/encoder for Google pprof `profile.proto` with gzip safety limits.
- 28 deterministic conformance rules (`PROF001`–`PROF025`, `PROF101`–`PROF102`) covering wire safety, schema, graph integrity, label hygiene, cardinality, cardinality/PII risk, aggregation semantics, node budgets, and baseline regressions.
- Canonical normalization with string/ID remapping, duplicate-stack folding, and reproducible SHA-256 profile identity.
- Deterministic text, JSON, and SARIF 2.1.0 reports with `--fail-on` CI gating.
- 20 clean and adversarial witness fixtures for offline red-team validation.

---

Baysöz Labs <baysozlabs@proton.me> | https://github.com/yazilimbaysoz-svg
