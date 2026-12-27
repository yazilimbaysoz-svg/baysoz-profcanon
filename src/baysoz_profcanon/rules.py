"""Baysöz Labs <baysozlabs@proton.me> — deterministic pprof conformance rule engine."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from typing import Any

from .model import Finding, Profile
from .semantics import (
    AGGREGATION_UNKNOWN,
    classify_aggregation,
    diff_stacks,
    overall_aggregation,
)


@dataclass(frozen=True, slots=True)
class RuleSpec:
    title: str
    severity: str
    cwe: str
    tags: tuple[str, ...]
    remediation: str
    references: tuple[str, ...] = ()


RULE_CATALOG: dict[str, RuleSpec] = {
    "PROF001": RuleSpec(
        "Malformed pprof protobuf or gzip container",
        "error",
        "CWE-20",
        ("wire-format", "adversarial-input"),
        "Regenerate the pprof payload with a conformant profiler and verify gzip integrity.",
    ),
    "PROF002": RuleSpec(
        "Missing sample_type declarations",
        "error",
        "CWE-20",
        ("schema", "pprof"),
        "Declare at least one ValueType in Profile.sample_type so sample values have units.",
        ("https://github.com/parca-dev/parca/issues/3895",),
    ),
    "PROF003": RuleSpec(
        "Missing period_type declaration",
        "error",
        "CWE-20",
        ("schema", "pprof"),
        "Declare Profile.period_type (for example cpu/nanoseconds) so sampling rate is interpretable.",
        ("https://github.com/parca-dev/parca/issues/3895",),
    ),
    "PROF004": RuleSpec(
        "Non-positive sampling period",
        "error",
        "CWE-682",
        ("schema", "period"),
        "Set Profile.period to a positive integer matching the sampling unit in period_type.",
        ("https://github.com/grafana/pyroscope/issues/2104",),
    ),
    "PROF005": RuleSpec(
        "Invalid string_table sentinel",
        "error",
        "CWE-20",
        ("schema", "string-table"),
        "Start string_table with the empty string at index 0 per profile.proto.",
    ),
    "PROF006": RuleSpec(
        "Out-of-range string_table reference",
        "error",
        "CWE-20",
        ("bounds", "string-table"),
        "Validate all int64 string indices against len(string_table) before serialization.",
    ),
    "PROF007": RuleSpec(
        "Sample value arity mismatch",
        "error",
        "CWE-20",
        ("schema", "sample"),
        "Emit exactly len(Profile.sample_type) values for every Sample.",
    ),
    "PROF008": RuleSpec(
        "Negative sample value",
        "error",
        "CWE-682",
        ("semantics", "sample"),
        "Non-negative counters are required; negative values indicate corrupt delta arithmetic.",
    ),
    "PROF009": RuleSpec(
        "Empty or all-zero profile samples",
        "warning",
        "CWE-682",
        ("semantics", "empty"),
        "Verify the profiler collection window; empty profiles can silently suppress CI regression gates.",
    ),
    "PROF010": RuleSpec(
        "Invalid location_id reference",
        "error",
        "CWE-20",
        ("bounds", "locations"),
        "Ensure every Sample.location_id references an existing Profile.location entry.",
    ),
    "PROF011": RuleSpec(
        "Invalid function_id reference",
        "error",
        "CWE-20",
        ("bounds", "functions"),
        "Ensure every Line.function_id references an existing Profile.function entry.",
    ),
    "PROF012": RuleSpec(
        "Invalid mapping geometry or reference",
        "error",
        "CWE-20",
        ("bounds", "mappings"),
        "Ensure mapping.start < mapping.limit and location.mapping_id references a declared Mapping.",
        ("https://github.com/grafana/pyroscope/issues/3111",),
    ),
    "PROF013": RuleSpec(
        "Overlapping executable mappings",
        "warning",
        "CWE-682",
        ("mappings", "symbolication"),
        "Split or deduplicate overlapping [start, limit) ranges; symbol lookups may pick the wrong binary.",
    ),
    "PROF014": RuleSpec(
        "Invalid default_sample_type",
        "error",
        "CWE-20",
        ("bounds", "sample-type"),
        "Set default_sample_type to a valid index in Profile.sample_type.",
    ),
    "PROF015": RuleSpec(
        "Invalid or conflicting frame filters",
        "warning",
        "CWE-20",
        ("schema", "frames"),
        "Use only one of drop_frames/keep_frames and ensure it names a valid function string.",
    ),
    "PROF016": RuleSpec(
        "Duplicate entity identifiers",
        "error",
        "CWE-20",
        ("identity", "pprof"),
        "Assign unique positive IDs to Mapping, Location, and Function messages.",
    ),
    "PROF017": RuleSpec(
        "Unresolved stack frames",
        "warning",
        "CWE-682",
        ("symbolication", "quality"),
        "Ship debug symbols or build IDs so profiled addresses resolve to function names.",
        (
            "https://github.com/parca-dev/parca/issues/4205",
            "https://github.com/parca-dev/parca/issues/6581",
        ),
    ),
    "PROF018": RuleSpec(
        "Malformed pprof Label",
        "error",
        "CWE-20",
        ("schema", "labels"),
        "Provide unique label keys per sample and set either str or num (+num_unit), never both.",
    ),
    "PROF019": RuleSpec(
        "High-cardinality profiling labels",
        "warning",
        "CWE-400",
        ("cardinality", "cost"),
        "Bound label values (route templates, not raw URLs/IDs) to protect profiling storage and queries.",
        (
            "https://github.com/grafana/pyroscope/issues/3226",
            "https://github.com/grafana/pyroscope/issues/3037",
        ),
    ),
    "PROF020": RuleSpec(
        "Sensitive data in profiling labels",
        "warning",
        "CWE-200",
        ("privacy", "labels"),
        "Strip credential, token, and PII-looking keys/values before ingesting profiles.",
    ),
    "PROF021": RuleSpec(
        "Invalid profile timestamp or duration",
        "warning",
        "CWE-682",
        ("timing", "semantics"),
        "Populate positive time_nanos and non-negative duration_nanos from a monotonic clock.",
    ),
    "PROF022": RuleSpec(
        "Foldable duplicate stack traces",
        "warning",
        "CWE-682",
        ("normalization", "samples"),
        "Fold identical (location stack, label set) samples by summing values before ingestion.",
        ("https://github.com/parca-dev/parca/issues/1440",),
    ),
    "PROF023": RuleSpec(
        "Aggregation semantics hazard",
        "error",
        "CWE-682",
        ("delta", "cumulative", "merge"),
        "Keep delta, cumulative, and instantaneous value types in separate profiles and merge like with like.",
        (
            "https://github.com/grafana/pyroscope/issues/3616",
            "https://github.com/parca-dev/parca/issues/3402",
        ),
    ),
    "PROF024": RuleSpec(
        "Excessive profile node count",
        "warning",
        "CWE-400",
        ("budget", "truncation"),
        "Reduce max_nodes or prune uninteresting frames; post-merge truncation can distort flame graphs.",
        (
            "https://github.com/grafana/pyroscope/issues/5841",
            "https://github.com/grafana/pyroscope/issues/6296",
        ),
    ),
    "PROF025": RuleSpec(
        "Unknown or repeated protobuf fields",
        "note",
        "CWE-20",
        ("wire-format", "compatibility"),
        "Upgrade the decoder to profile.proto schema revision or reject non-conformant encoders.",
    ),
    "PROF026": RuleSpec(
        "Negative source line or column",
        "error",
        "CWE-20",
        ("bounds", "symbolication"),
        "Clamp or reject negative Line.line / Line.column values emitted by broken symbolizers.",
        ("https://github.com/parca-dev/parca/issues/2810",),
    ),
    "PROF101": RuleSpec(
        "Baseline schema incompatibility",
        "error",
        "CWE-682",
        ("diff", "schema"),
        "Compare profiles with identical sample_type and period_type declarations.",
    ),
    "PROF102": RuleSpec(
        "Stack cost regression above CI threshold",
        "error",
        "CWE-682",
        ("diff", "regression"),
        "Investigate the listed hot stacks or adjust --regression-pct for intentional capacity changes.",
    ),
}

_SENSITIVE_KEY = re.compile(
    r"(?i)(?:password|passwd|secret|token|api[_-]?key|authorization|cookie|session|ssn|email|mail|phone|credit|card|private[_-]?key|bearer)"
)
_SENSITIVE_VALUE = re.compile(
    r"(?i)(?:bearer\s+\S+|gh[pousr]_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})"
)
_RESERVED_LABEL_KEYS = {"samples", "value"}


def _label_tuple(lbl: Any) -> tuple[int, int, int, int]:
    return (lbl.key, lbl.str, lbl.num, lbl.num_unit)


def _finding(
    rule_id: str,
    message: str,
    evidence: dict[str, Any] | None = None,
    severity: str | None = None,
) -> Finding:
    spec = RULE_CATALOG[rule_id]
    return Finding(
        rule_id=rule_id,
        severity=severity or spec.severity,
        title=spec.title,
        message=message,
        remediation=spec.remediation,
        cwe=spec.cwe,
        tags=spec.tags,
        evidence=evidence or {},
    )


def _sample_label_text(profile: Profile, label_key: int, label_str: int) -> str:
    return f"{profile.string(label_key)}={profile.string(label_str)}"


def analyze(
    profile: Profile,
    *,
    max_nodes: int = 100_000,
    cardinality_threshold: int = 16,
    expected_aggregation: str | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    str_n = len(profile.string_table)

    def valid_str(idx: int) -> bool:
        return 0 <= idx < str_n

    if str_n == 0 or profile.string_table[0] != "":
        findings.append(
            _finding(
                "PROF005", f"string_table[0] must be empty string (len={str_n})", {"length": str_n}
            )
        )
    if not profile.sample_type:
        findings.append(_finding("PROF002", "Profile.sample_type is empty", {"count": 0}))
    if profile.period_type is None:
        findings.append(_finding("PROF003", "Profile.period_type is missing", {}))
    if profile.period <= 0:
        findings.append(
            _finding(
                "PROF004",
                f"Profile.period must be positive, got {profile.period}",
                {"period": profile.period},
            )
        )
    if not (0 <= profile.default_sample_type < len(profile.sample_type)):
        findings.append(
            _finding(
                "PROF014",
                "default_sample_type={} out of range (sample_type count={})".format(
                    profile.default_sample_type, len(profile.sample_type)
                ),
                {
                    "default_sample_type": profile.default_sample_type,
                    "sample_type_count": len(profile.sample_type),
                },
            )
        )

    string_refs: list[tuple[str, int]] = []
    for i, vt in enumerate(profile.sample_type):
        string_refs.append((f"sample_type[{i}].type", vt.type))
        string_refs.append((f"sample_type[{i}].unit", vt.unit))
    if profile.period_type is not None:
        string_refs.append(("period_type.type", profile.period_type.type))
        string_refs.append(("period_type.unit", profile.period_type.unit))
    for i, m in enumerate(profile.mapping):
        string_refs.append((f"mapping[{i}].file", m.file))
        string_refs.append((f"mapping[{i}].build_id", m.build_id))
    for i, fn in enumerate(profile.function):
        for field, idx in (
            ("name", fn.name),
            ("system_name", fn.system_name),
            ("filename", fn.filename),
        ):
            string_refs.append((f"function[{i}].{field}", idx))
    for i, idx in enumerate(profile.comment):
        string_refs.append((f"comment[{i}]", idx))
    if profile.drop_frames:
        string_refs.append(("drop_frames", profile.drop_frames))
    if profile.keep_frames:
        string_refs.append(("keep_frames", profile.keep_frames))

    bad_string_refs = [(path, idx) for path, idx in string_refs if idx < 0 or idx >= str_n]
    if bad_string_refs:
        findings.append(
            _finding(
                "PROF006",
                f"{len(bad_string_refs)} string_table index reference(s) out of range",
                {"examples": bad_string_refs[:8], "total": len(bad_string_refs)},
            )
        )

    if profile.drop_frames and profile.keep_frames:
        findings.append(
            _finding(
                "PROF015",
                "Both drop_frames and keep_frames are set",
                {"drop_frames": profile.drop_frames, "keep_frames": profile.keep_frames},
            )
        )
    for field, idx in (("drop_frames", profile.drop_frames), ("keep_frames", profile.keep_frames)):
        if idx and not valid_str(idx):
            findings.append(
                _finding(
                    "PROF015",
                    f"{field} string index {idx} out of range",
                    {"field": field, "index": idx},
                )
            )

    mapping_ids = [m.id for m in profile.mapping]
    location_ids = [loc.id for loc in profile.location]
    function_ids = [fn.id for fn in profile.function]
    for label, ids in (
        ("mapping", mapping_ids),
        ("location", location_ids),
        ("function", function_ids),
    ):
        counts = Counter(ids)
        dupes = sorted(i for i in counts if i == 0 or counts[i] > 1)
        if dupes:
            findings.append(
                _finding(
                    "PROF016",
                    f"Invalid or duplicate {label} IDs: {dupes[:8]}",
                    {"entity": label, "ids": dupes[:8], "total": len(dupes)},
                )
            )

    map_by_id = {m.id: m for m in profile.mapping}
    for i, m in enumerate(profile.mapping):
        if m.start >= m.limit or m.offset > m.start:
            findings.append(
                _finding(
                    "PROF012",
                    f"mapping[{i}] has invalid geometry start={m.start} limit={m.limit} offset={m.offset}",
                    {"index": i, "start": m.start, "limit": m.limit, "offset": m.offset},
                )
            )
    ranges = sorted(
        ((m.start, m.limit, i) for i, m in enumerate(profile.mapping) if m.start < m.limit)
    )
    overlaps: list[list[int]] = []
    for a, b in zip(ranges, ranges[1:], strict=False):
        if a[1] > b[0]:
            overlaps.append([a[2], b[2]])
    if overlaps:
        findings.append(
            _finding(
                "PROF013",
                f"{len(overlaps)} overlapping mapping pair(s) detected",
                {"pairs": overlaps[:8], "total": len(overlaps)},
            )
        )

    unresolved = 0
    for i, loc in enumerate(profile.location):
        if loc.mapping_id and loc.mapping_id not in map_by_id:
            findings.append(
                _finding(
                    "PROF012",
                    f"location[{i}].mapping_id={loc.mapping_id} not declared",
                    {"location": i, "mapping_id": loc.mapping_id},
                )
            )
        if loc.address and not loc.line:
            unresolved += 1
        for j, ln in enumerate(loc.line):
            if ln.function_id not in function_ids:
                findings.append(
                    _finding(
                        "PROF011",
                        f"location[{i}].line[{j}].function_id={ln.function_id} not declared",
                        {"location": i, "line": j, "function_id": ln.function_id},
                    )
                )
                break
            if ln.line < 0 or ln.column < 0:
                findings.append(
                    _finding(
                        "PROF026",
                        f"location[{i}].line[{j}] has negative position ({ln.line}, {ln.column})",
                        {"location": i, "line": j, "source_line": ln.line, "column": ln.column},
                    )
                )
                break
    if profile.location and unresolved / len(profile.location) >= 0.20:
        findings.append(
            _finding(
                "PROF017",
                f"{unresolved}/{len(profile.location)} locations have no resolved symbol lines",
                {"unresolved": unresolved, "location_count": len(profile.location)},
            )
        )

    arity = len(profile.sample_type)
    seen_stacks: dict[tuple[Any, ...], int] = {}
    duplicate_stacks = 0
    label_values: dict[str, set[str]] = {}
    sensitive_hits: list[str] = []
    negative_values = 0
    non_zero_samples = 0

    for i, sample in enumerate(profile.sample):
        if arity and len(sample.value) != arity:
            findings.append(
                _finding(
                    "PROF007",
                    f"sample[{i}] has {len(sample.value)} values but {arity} sample_type entries",
                    {"sample": i, "values": len(sample.value), "expected": arity},
                )
            )
        for val in sample.value:
            if val < 0:
                negative_values += 1
            elif val > 0:
                non_zero_samples += 1
        bad_lid = next((lid for lid in sample.location_id if lid not in location_ids), None)
        if bad_lid is not None:
            findings.append(
                _finding(
                    "PROF010",
                    f"sample[{i}] references undeclared location_id={bad_lid}",
                    {"sample": i, "location_id": bad_lid},
                )
            )
        key_set: set[int] = set()
        for lbl in sample.label:
            key_name = profile.string(lbl.key)
            val_text = profile.string(lbl.str) if lbl.has_str() else str(lbl.num)
            display = f"{key_name}={val_text}"
            if lbl.key not in key_set:
                key_set.add(lbl.key)
            else:
                findings.append(
                    _finding(
                        "PROF018",
                        f"sample[{i}] repeats label key {key_name!r}",
                        {"sample": i, "label": display},
                    )
                )
            if lbl.has_str() and (lbl.num != 0 or lbl.num_unit != 0):
                findings.append(
                    _finding(
                        "PROF018",
                        f"sample[{i}] label {key_name!r} sets both str and num",
                        {"sample": i, "label": display},
                    )
                )
            if lbl.num_unit and lbl.num == 0:
                findings.append(
                    _finding(
                        "PROF018",
                        f"sample[{i}] label {key_name!r} sets num_unit without num",
                        {"sample": i, "label": display},
                    )
                )
            if (
                not valid_str(lbl.key)
                or (lbl.has_str() and not valid_str(lbl.str))
                or (lbl.num_unit and not valid_str(lbl.num_unit))
            ):
                findings.append(
                    _finding(
                        "PROF006",
                        f"sample[{i}] label has out-of-range string index",
                        {"sample": i, "label": display},
                    )
                )
            if key_name in _RESERVED_LABEL_KEYS:
                findings.append(
                    _finding(
                        "PROF018",
                        f"sample[{i}] uses reserved label key {key_name!r}",
                        {"sample": i, "label": display},
                    )
                )
            label_values.setdefault(key_name, set()).add(val_text)
            if _SENSITIVE_KEY.search(key_name) or _SENSITIVE_VALUE.search(val_text):
                if len(sensitive_hits) < 8:
                    sensitive_hits.append(display)
        stack_key = (sample.location_id, tuple(sorted(_label_tuple(lbl) for lbl in sample.label)))
        if stack_key in seen_stacks:
            duplicate_stacks += 1
        else:
            seen_stacks[stack_key] = i

    if negative_values:
        findings.append(
            _finding(
                "PROF008",
                f"{negative_values} negative sample value(s) detected",
                {"count": negative_values},
            )
        )
    if not profile.sample or non_zero_samples == 0:
        findings.append(
            _finding(
                "PROF009",
                f"profile has {len(profile.sample)} samples and {non_zero_samples} non-zero values",
                {"samples": len(profile.sample), "non_zero_values": non_zero_samples},
            )
        )

    high_card = {
        k: len(vals) for k, vals in label_values.items() if len(vals) > cardinality_threshold
    }
    if high_card:
        findings.append(
            _finding(
                "PROF019",
                f"label cardinality exceeds threshold {cardinality_threshold}: {sorted(high_card.items())[:8]}",
                {
                    "threshold": cardinality_threshold,
                    "exceeding": dict(sorted(high_card.items())[:8]),
                    "distinct_keys": len(label_values),
                },
            )
        )
    elif len(label_values) > 8:
        findings.append(
            _finding(
                "PROF019",
                f"{len(label_values)} distinct label keys may inflate storage",
                {"distinct_keys": len(label_values), "threshold": 8},
            )
        )
    if sensitive_hits:
        findings.append(
            _finding(
                "PROF020",
                f"sensitive-looking labels detected: {sensitive_hits}",
                {"examples": sensitive_hits},
            )
        )
    if duplicate_stacks:
        findings.append(
            _finding(
                "PROF022",
                f"{duplicate_stacks} duplicate stack/label entries can be folded",
                {"foldable_samples": duplicate_stacks, "total_samples": len(profile.sample)},
            )
        )

    if profile.time_nanos <= 0 or profile.duration_nanos < 0:
        findings.append(
            _finding(
                "PROF021",
                f"invalid timing: time_nanos={profile.time_nanos}, duration_nanos={profile.duration_nanos}",
                {"time_nanos": profile.time_nanos, "duration_nanos": profile.duration_nanos},
            )
        )

    classes = classify_aggregation(profile)
    distinct_classes = {v for v in classes.values() if v != AGGREGATION_UNKNOWN}
    if len(distinct_classes) > 1:
        findings.append(
            _finding(
                "PROF023",
                f"mixed aggregation semantics in one profile: {sorted(distinct_classes)}",
                {"classes": classes, "overall": "mixed"},
            )
        )
    if expected_aggregation and expected_aggregation != "auto":
        overall = overall_aggregation(profile)
        if overall != expected_aggregation and overall != AGGREGATION_UNKNOWN:
            findings.append(
                _finding(
                    "PROF023",
                    f"expected {expected_aggregation} aggregation but profile classifies as {overall}",
                    {"expected": expected_aggregation, "actual": overall, "classes": classes},
                )
            )
    if negative_values and overall_aggregation(profile) in {"delta", "cumulative"}:
        findings.append(
            _finding(
                "PROF023",
                "negative values in a delta/cumulative profile indicate broken differencing",
                {"negative_values": negative_values},
            )
        )

    nodes = max(len(profile.sample), len(profile.location))
    if nodes > max_nodes:
        findings.append(
            _finding(
                "PROF024",
                f"profile node count {nodes} exceeds budget {max_nodes}",
                {"nodes": nodes, "max_nodes": max_nodes},
            )
        )
    if profile.unknown_fields:
        findings.append(
            _finding(
                "PROF025",
                f"unknown or repeated protobuf fields: {profile.unknown_fields}",
                {"fields": profile.unknown_fields},
            )
        )
    return sorted(findings, key=lambda f: f.sort_key())


def compare(
    baseline: Profile,
    candidate: Profile,
    *,
    regression_pct: float = 25.0,
    top_n: int = 10,
    value_index: int = 0,
) -> list[Finding]:
    findings: list[Finding] = []
    base_types = [baseline.value_type_name(vt) for vt in baseline.sample_type]
    cand_types = [candidate.value_type_name(vt) for vt in candidate.sample_type]
    if (
        base_types != cand_types
        or baseline.period_type != candidate.period_type
        or baseline.period != candidate.period
    ):
        findings.append(
            _finding(
                "PROF101",
                "baseline and candidate sample_type/period_type schemas differ",
                {
                    "baseline_sample_types": base_types,
                    "candidate_sample_types": cand_types,
                    "baseline_period": baseline.period,
                    "candidate_period": candidate.period,
                },
            )
        )
        return findings
    changes = diff_stacks(
        baseline, candidate, value_index=value_index, regression_pct=regression_pct, top_n=top_n
    )
    if changes:
        findings.append(
            _finding(
                "PROF102",
                f"{len(changes)} stack(s) regressed by at least {regression_pct}%",
                {"regression_pct": regression_pct, "hotspots": changes},
            )
        )
    return findings
