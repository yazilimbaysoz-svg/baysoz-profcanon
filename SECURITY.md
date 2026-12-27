# Security Policy — Baysöz Labs <baysozlabs@proton.me>

## Supported versions
- `1.0.x` — Python 3.13+, standard library only.

## Threat model
`baysoz-profcanon` consumes untrusted, potentially hostile pprof payloads in CI and red-team workflows. All input is treated as adversarial:

- **Decompression bombs:** gzip streams are bounded to 32 MiB decompressed (`MAX_DECOMPRESSED_BYTES`), and raw inputs to 32 MiB/64 MiB compressed.
- **Wire corruption:** varints are capped at 10 bytes with overflow checks; truncated fixed32/fixed64 and length-delimited fields are rejected; protobuf groups and invalid wire types are rejected.
- **Index confusion:** every `string_table`, `location_id`, `function_id`, and `mapping_id` reference is bounds-checked; findings carry bounded evidence (max 8 examples).
- **Data exposure:** `PROF020` warns on credential/PII-looking label keys and values before profiles reach shared storage.
- **Supply chain:** zero runtime dependencies; no network access, no subprocesses, no dynamic evaluation, no local LLMs or heavy services.

## Reporting vulnerabilities
Report privately to **baysozlabs@proton.me** with a reproducible witness (the `witness` subcommand is provided for safe fixture generation). Do not open public issues for exploitable defects.

## Disclosure
Baysöz Labs acknowledges reports within 72 hours, provides a mitigation or fix timeline, and credits reporters on request in `CHANGELOG.md`.

---

Baysöz Labs <baysozlabs@proton.me> | https://github.com/yazilimbaysoz-svg
