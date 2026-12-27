# Architecture — Baysöz Labs <baysozlabs@proton.me>

## 1. System shape

`baysoz-profcanon` is a single-process, offline, deterministic CLI/library. No daemons, databases, network clients, or model runtimes.

```
      pprof / pprof.gz bytes
               |
     +---------v-------------------+
     | pprof_wire.decode_profile   |  bounded gzip + proto2 wire decode
     |  (MAX_DECOMPRESSED 32 MiB)  |  PROF001 on corruption
     +---------+-------------------+
               | ParseResult(profile | error finding)
     +---------v-------------------+     +-------------------------+
     | rules.analyze (PROF002-025) |     | witnesses.build_witness  |
     | semantics.classify_aggregation |  | 20 deterministic fixtures|
     +---------+---------+---------+     +------------+------------+
               |         |                            |
               |         v                            v
               |  +-------------------------+   adversarial red-team
               |  | semantics.canonicalize  |   & Supply to check/diff
               |  |  string/ID remap, fold  |
               |  |  canonical SHA-256      |
               |  +------------+------------+
               |               |
     +---------v---------+      |      +----------------------+
     | baseline profile  |      |      | rules.compare        |
     | rules.compare     |<-----+----->| PROF101 / PROF102    |
     +---------+---------+             +----------+-----------+
               |                                  |
     +---------v----------------------------------v---------+
     | sarif.build_sarif | textfmt.render_text | render_json |
     | deterministic report + --fail-on CI gate (0 / 1 / 2) |
     +------------------------------------------------------+
```

## 2. Module responsibilities

| Module | Responsibility |
| --- | --- |
| `model.py` | Frozen dataclasses for `Profile` and `Finding`, attribution constants |
| `pprof_wire.py` | Strict proto2 wire reader/writer and bounded gzip container codec |
| `semantics.py` | Aggregation classification, canonical normalization, SHA-256 identity, stack diff |
| `rules.py` | `RULE_CATALOG` (28 rules) plus `analyze()` and `compare()` |
| `sarif.py` | SARIF 2.1.0 report construction with rule metadata and CWE tags |
| `textfmt.py` | Human-readable and JSON report renderers |
| `witnesses.py` | Deterministic builder for clean and adversarial pprof fixtures |
| `cli.py` / `__main__.py` | `check`, `normalize`, `diff`, `witness` subcommands and CI exit codes |

## 3. Wire-format handling

`profile.proto` fields 1-14 are decoded with strict typing:

- Varints capped at 10 bytes with 64-bit overflow rejection; signed `int64` decoded as two's complement.
- Wire types 3/4 (groups) and 6/7 rejected; unknown field numbers counted for `PROF025` rather than silently ignored.
- Repeated numeric fields accept both unpacked varint and packed length-delimited encodings.
- `string_table` decoded with strict UTF-8.
- gzip decompression bounded to 32 MiB with `zlib.decompressobj`, EOF verification, CRC validation via zlib, and trailing-byte rejection.

Canonical re-encoding emits fields in ascending tag order using packed repeated numeric fields and deterministic string/ID remapping, so equal semantic profiles yield byte-identical payloads and identical SHA-256 digests.

## 4. Rule taxonomy

| Range | Domain | Example rules |
| --- | --- | --- |
| `PROF001` | Container / wire safety | Truncated varint, corrupted gzip, zip bomb |
| `PROF002-006` | Core schema | Missing `sample_type`/`period_type`, bad `period`, string sentinel, out-of-range indices |
| `PROF007-009` | Sample values | Arity mismatch, negative values, empty/zero profile |
| `PROF010-017` | Graph integrity | Location/function/mapping references, mapping geometry & overlap, duplicate IDs, unresolved frames |
| `PROF018-021` | Labels & timing | Label enum conflict, reserved/duplicate keys, cardinality, PII, timestamp sanity |
| `PROF022-025` | Normalization & budget | Foldable duplicate stacks, mixed aggregation, node budget, unknown fields |
| `PROF101-102` | Baseline diff | Schema incompatibility, stack-cost regression above `--regression-pct` |

Every finding carries `rule_id`, `severity`, `title`, `message`, `remediation`, `cwe`, `tags`, and bounded `evidence`. Findings are sorted deterministically by `(rule_id, severity, message, evidence)`.

## 5. Aggregation classification

Value-type names are classified into:

- `delta` — `cpu/nanoseconds`, `samples/count`, `wall/nanoseconds`, and custom count/sample types
- `cumulative` — `alloc_objects/count`, `alloc_space/bytes`
- `instant` — `inuse_objects/count`, `inuse_space/bytes`, goroutine gauges
- `unknown` — unrecognized custom types

`Profile.comment` strings may override classification (`aggregation=delta|cumulative|instant`, `delta=true|false`). Mixing distinct classes in a single profile triggers `PROF023` because summing delta counters with instantaneous gauges is mathematically invalid.

## 6. Normalization algorithm (`canonicalize`)

1. Rebuild `string_table` as `[""] + sorted(unique referenced strings)`; remap all indices.
2. Deduplicate and sort `Mapping` by geometry + file/build ID; assign IDs 1..N.
3. Deduplicate and sort `Function` by name/system_name/filename/start_line; assign IDs 1..N.
4. Deduplicate and sort `Location` by remapped mapping, address, lines, folded flag; assign IDs 1..N.
5. Sort labels within each sample; fold samples with identical `(location_ids, labels)` by summing values when `fold_duplicates=True`.
6. Sort samples deterministically and encode `profile.proto`.

Note: `sample_type` ordering is preserved so canonicalization never changes measurement meaning or invalidates `default_sample_type`.

## 7. Determinism and CI contract

- No wall-clock values, randomness, or environment-dependent paths in any report.
- Exit `0` = gate pass, `1` = findings at or above `--fail-on`, `2` = input/IO/usage error.
- Default `--fail-on error`; warnings can be promoted with `--fail-on warning`.
- SARIF 2.1.0 output is schema-valid and includes tool organization, contact attribution, CWE properties, rule help URIs, and bounded evidence.

## 8. Security boundary

Untrusted pprof bytes are treated as hostile input: all lengths, indices, and allocation budgets are validated before use; decompression is capped; report evidence lists are truncated to 8 examples; no dynamic code execution, subprocess spawning, or outbound network calls occur.

---

Baysöz Labs <baysozlabs@proton.me> | https://github.com/yazilimbaysoz-svg
