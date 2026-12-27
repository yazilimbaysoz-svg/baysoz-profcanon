# Market Research — Baysöz Labs <baysozlabs@proton.me>

**Project:** `baysoz-profcanon` · **Division:** Principal Engineering Division (systems-observability)
**Research date:** 2026-12-27 · **Evidence sources:** live `gh search repos`, `gh search issues`, and the 100-repository Baysöz Labs prior-art corpus (`/home/runner/work/_temp/existing-repos.json`).

## 1. Executive thesis

Continuous profiling has become a first-class production observability signal alongside metrics, logs, and traces, yet **the pprof wire and semantic layer has no offline conformance, normalization, or CI-gate oracle**. Ingestion pipelines (Pyroscope, Parca, Phlare, Coroot, Perforator, OTel Collector profiling receivers) accept opaque `profile.proto` blobs from Go, Rust, C++, Python, Node.js, and eBPF agents. When a producer emits malformed indices, mixed delta/cumulative/gauge value types, unbounded label cardinality, or duplicate stacks, failures surface only downstream as malformed flame graphs, inflated storage bills, or silently disabled regression gates.

`baysoz-profcanon` fills that trust boundary: a zero-service, deterministic, pure-Python 3.13+ CLI/library that decodes real gzipped `profile.proto` bytes, enforces 28 wire/schema/semantic/aggregation rules, emits reproducible canonical SHA-256 identities, and produces deterministic SARIF 2.1.0 CI gates plus a 20-case adversarial witness corpus.

## 2. Live ecosystem star evidence (`gh search repos`, 2026-12-27)

| Repository | Stars | Relevance |
| --- | ---: | --- |
| `grafana/pyroscope` | 11,776 | Continuous profiling platform, pprof ingestion & flamegraphs |
| `google/pprof` | 9,345 | Canonical `profile.proto` specification and toolchain |
| `coroot/coroot` | 8,070 | APM combining continuous profiling with SLOs |
| `parca-dev/parca` | 5,038 | pprof normalization, symbolization, delta profiles |
| `yandex/perforator` | 3,436 | Cluster-wide eBPF profiling |
| `grafana-cold-storage/phlare` | 2,016 | Horizontally scalable pprof aggregation |
| `tikv/pprof-rs` | 1,666 | Rust pprof producer |
| `parca-dev/parca-agent` | 755 | eBPF always-on CPU/GPU profiler |
| `google/perf_data_converter` | 348 | Linux `perf` to `profile.proto` conversion |

This is a multi-hundred-thousand-star ecosystem with a single shared binary interchange format, and no independent pre-ingestion conformance gate.

## 3. Live open-issue pain points (`gh search issues`, 2026-12-27)

### 3.1 Schema and wire validation
- **parca-dev/parca #3895** — *"Validate profiles to require period type and sample type"*: missing `sample_type`/`period_type` passes ingestion and breaks downstream query math.
- **parca-dev/parca #3111** — *"Restore mapping BuildID"*: lost build IDs make symbolization unreproducible.
- **grafana/pyroscope #2104** — *"Pprof API period can be wrong"*: incorrect `period` silently corrupts CPU time normalization.
- **grafana/pyroscope #2254** — *"PGO error: profile does not contain a sample index with value/type 'samples/count' or 'cpu/nanoseconds'"*: absent sample types crash profile-guided optimization workflows.

### 3.2 Delta / cumulative / instantaneous semantics
- **grafana/pyroscope #3616** — *"Malformed flame graph when importing delta heap profile from Go"*: delta heap data interpreted as cumulative produces nonsensical flame graphs.
- **parca-dev/parca #3402** — *"Default memory profiling to delta profiles"*.
- **parca-dev/parca #2598** — *"Support to query QueryRange non-delta profiles buckets from FrostDB"*.
- **grafana/pyroscope #4359** — *"distributor: investigate if we need to perform profile normalization after relabeling"*.

`baysoz-profcanon` classifies every `sample_type` (`delta`, `cumulative`, `instant`, `unknown`) with comment override support (`aggregation=...`, `delta=true|false`), rejects mixed semantics in a single profile, and supports `--aggregation` expected-value gates.

### 3.3 Normalization, deduplication and truncation
- **parca-dev/parca #1440** — *"Sum duplicate stack traces during normalization"*.
- **grafana/pyroscope #5841** — *"SelectMergeProfile: pprof max_nodes truncation is not reapplied after merges"*.
- **grafana/pyroscope #6296** — *"docs: maxNodes above max_flamegraph_nodes_max is rejected, not capped"*.
- **grafana/pyroscope #3959** — *"Add a metric to keep track of the discarded samples"*.

`baysoz-profcanon` folds duplicate `(location stack, label set)` samples deterministically, exposes `--max-nodes` budget enforcement, and emits a canonical SHA-256 identity over reserialized `profile.proto` bytes so CI can detect producer regressions byte-for-byte.

### 3.4 Symbolication and cardinality
- **parca-dev/parca #4205** (20 comments) — *"No symbols in Node.JS application"*; **#6581** — *"Go binaries without DWARF show ?? when an external addr2line is set"*; **#1757** — *"Native dwarf symbolization seems to fail with err=ErrUnknownPC"*; **#2810** — *"DWARF-based symbolization panic"*.
- **grafana/pyroscope #3226** — *"When fetching label names, the API should return their cardinality"*; **#3037** — *"Better support for high cardinality labels values retrieval"*; **#4262** — *"Differentiate between different label scopes"*.

`baysoz-profcanon` flags unresolved frame ratios, malformed labels (`str`+`num` overlap, duplicate keys, orphan `num_unit`), cardinality above configurable thresholds, and sensitive/PII-looking label values before ingestion.

### 3.5 Emerging OpenTelemetry Profiles signal
- `open-telemetry/otel-arrow` **#2303** — *"OpenTelemetry Profiles signal"*.
- `open-telemetry/opentelemetry-js` — *"Add support for profiling signal in sdk"* (7 comments).
- `open-telemetry/weaver` — *"Define profiling signals using weaver"*.
- `open-telemetry/opentelemetry-collector-contrib` — *"[k8sattributes] Add e2e testing for profiles signal"*.

As the OTel Profiles signal matures in 2026-2027, pprof remains the dominant serialization substrate; a format-level conformance oracle is prerequisite infrastructure regardless of collector choice.

## 4. Prior-art gap audit

Keyword audit across all 100 entries in `existing-repos.json`:

| Keyword | Existing Baysöz Labs repos |
| --- | ---: |
| `pprof` | 0 |
| `profil` | 0 |
| `flame` | 0 |
| `stack` | 0 |
| `symbol` | 0 |
| `heap` | 0 |
| `cgroup` / `psi` | 0 |

Adjacent existing tools cover OTLP traces/metrics/logs, Prometheus rules and exposition, Kubernetes policy, and web/crypto trust boundaries — **none parse pprof, model aggregation semantics, normalize stack traces, or gate CI on profiling data**. `baysoz-profcanon` is therefore non-redundant and fills a distinct production observability niche.

## 5. Why this is not a toy utility

- Full dependency-free proto2 wire decoder/encoder for `profile.proto` (14 top-level fields, varint/packed/unpacked/fixed32/fixed64 wire types, strict 64-bit overflow and bounds checks).
- Bounded gzip decompression with zip-bomb and trailing-garbage rejection.
- 28 documented rules with CWE mappings, GitHub issue references, and bounded structured evidence.
- Semantic canonicalization (string interning, ID remapping, stack/label folding, deterministic ordering) plus SHA-256 identity.
- Cross-profile baseline diff with schema compatibility and stack-cost regression gating.
- SARIF 2.1.0 output compatible with GitHub Code Scanning and enterprise CI.
- 20 deterministic adversarial witnesses, including corrupt wire, decompression bomb, index poisoning, aggregation confusion, cardinality explosion, PII leakage, and regression fixtures.

## 6. Operating constraints

Python 3.13+, standard library only, zero background services, zero local LLMs, zero network access at runtime. Designed for CI (milliseconds to low seconds on production-sized profiles) and reproducible offline red-team exercises.

---

Baysöz Labs <baysozlabs@proton.me> | https://github.com/yazilimbaysoz-svg
