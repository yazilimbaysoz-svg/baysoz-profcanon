# baysoz-profcanon

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-profcanon/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-profcanon/actions/workflows/ci.yml)
[![Python 3.13+](https://img.shields.io/badge/python-3.13%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-orange.svg)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/)
[![Baysöz Labs](https://img.shields.io/badge/maintained%20by-Bays%C3%B6z%20Labs-111827.svg)](https://github.com/yazilimbaysoz-svg)

**Offline pprof conformance, canonical normalization and adversarial-witness oracle with deterministic SARIF 2.1.0 CI gates.**

Developed by **Baysöz Labs <baysozlabs@proton.me>** · https://github.com/yazilimbaysoz-svg

## Why it exists

Continuous profiling (Pyroscope, Parca, Phlare, Coroot, Perforator, OTel Profiles) exchanges data as Google pprof `profile.proto` blobs. Malformed indices, mixed delta/cumulative/instantaneous value types, high-cardinality labels, and duplicate stacks silently corrupt flame graphs and storage. `baysoz-profcanon` gates these failures at the producer/CI boundary without running any service, agent, or LLM.

See [`docs/MARKET_RESEARCH.md`](docs/MARKET_RESEARCH.md) for the live GitHub trend and open-issue justification, and [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the internal design.

## Install

```bash
uv venv
uv pip install -e .
```

Python 3.13+, standard library only, zero runtime dependencies, zero background services.

## Architecture

```
pprof(.gz) -> bounded gzip + proto2 wire decode -> 28 conformance rules
                                    |                      |
                                    v                      v
                         canonical normalization     SARIF 2.1.0 / JSON / text
                         + SHA-256 identity           --fail-on CI gate (0/1/2)
                                    |
                         baseline diff (PROF101/102)
```

- `src/baysoz_profcanon/pprof_wire.py` — strict proto2 `profile.proto` codec + 32 MiB gzip bomb guard
- `src/baysoz_profcanon/rules.py` — 28 deterministic rules (`PROF001`–`PROF025`, `PROF101`–`PROF102`)
- `src/baysoz_profcanon/semantics.py` — aggregation classification, canonical identity, stack diff
- `src/baysoz_profcanon/witnesses.py` — 20 clean/adversarial deterministic pprof fixtures

## Real CLI output

```
$ baysoz-profcanon --version
baysoz-profcanon 1.0.0 — Baysöz Labs <baysozlabs@proton.me>

$ baysoz-profcanon witness clean_cpu --out /tmp/clean_cpu.pprof.gz
wrote clean_cpu (403 bytes) — Baysöz Labs <baysozlabs@proton.me>

$ baysoz-profcanon check /tmp/clean_cpu.pprof.gz
baysoz-profcanon 1.0.0 — Baysöz Labs <baysozlabs@proton.me>
source: clean_cpu.pprof.gz
aggregation: delta | samples: 5 | canonical sha256: df287cc0a9ab52ef
findings: 0 (errors: 0, warnings: 0, notes: 0)
gate: error -> PASS

attribution: Baysöz Labs <baysozlabs@proton.me>
```

## CI usage

```bash
baysoz-profcanon check profiles/cpu.pprof.gz \
  --format sarif --output cpu.sarif --fail-on error --aggregation delta

baysoz-profcanon check profiles/cpu.pprof.gz \
  --baseline profiles/cpu-baseline.pprof.gz --regression-pct 25 --fail-on error

baysoz-profcanon normalize profiles/cpu.pprof.gz --digest-only
baysoz-profcanon witness --list
```

Exit codes: `0` gate pass, `1` findings at/above `--fail-on`, `2` input/IO/usage error.

## Security

Untrusted pprof bytes are hostile input: bounded decompression, strict wire/index validation, and bounded evidence. Report vulnerabilities privately to **baysozlabs@proton.me**. See [`SECURITY.md`](SECURITY.md).

## License

MIT — Copyright (c) 2026 **Baysöz Labs <baysozlabs@proton.me>**. See [`LICENSE`](LICENSE).

---

Baysöz Labs <baysozlabs@proton.me> | https://github.com/yazilimbaysoz-svg
