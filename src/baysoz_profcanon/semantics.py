"""Baysöz Labs <baysozlabs@proton.me> — aggregation semantics and canonical normalization."""

from __future__ import annotations

import hashlib
from typing import Any

from .model import Function, Label, Line, Location, Mapping, Profile, Sample, ValueType
from .pprof_wire import encode_profile

AGGREGATION_DELTA = "delta"
AGGREGATION_CUMULATIVE = "cumulative"
AGGREGATION_INSTANT = "instant"
AGGREGATION_UNKNOWN = "unknown"

_DELTA_TYPES = {"cpu/nanoseconds", "samples/count", "wall/nanoseconds", "cpu/time", "wall/time"}
_CUMULATIVE_TYPES = {"alloc_objects/count", "alloc_space/bytes"}
_INSTANT_TYPES = {
    "inuse_objects/count",
    "inuse_space/bytes",
    "goroutines/count",
    "goroutine_count/count",
}


def classify_value_type(name: str) -> str:
    normalized = name.strip().lower()
    if normalized in _DELTA_TYPES:
        return AGGREGATION_DELTA
    if normalized in _CUMULATIVE_TYPES:
        return AGGREGATION_CUMULATIVE
    if normalized in _INSTANT_TYPES:
        return AGGREGATION_INSTANT
    stem, _, unit = normalized.partition("/")
    if stem.startswith("inuse_"):
        return AGGREGATION_INSTANT
    if stem.startswith("alloc_"):
        return AGGREGATION_CUMULATIVE
    if unit in {"count", "nanoseconds", "samples"} and not stem.startswith("inuse_"):
        return AGGREGATION_DELTA
    return AGGREGATION_UNKNOWN


def comment_override(profile: Profile) -> str | None:
    for idx in profile.comment:
        if not (0 <= idx < len(profile.string_table)):
            continue
        text = profile.string_table[idx].strip().lower()
        if text.startswith("aggregation="):
            value = text.split("=", 1)[1]
            if value in {AGGREGATION_DELTA, AGGREGATION_CUMULATIVE, AGGREGATION_INSTANT}:
                return value
        if text == "delta=true" or text.startswith("delta:"):
            return AGGREGATION_DELTA
        if text == "delta=false" or text.startswith("cumulative:"):
            return AGGREGATION_CUMULATIVE
    return None


def classify_aggregation(profile: Profile) -> dict[str, str]:
    override = comment_override(profile)
    if override is not None:
        return {str(i): override for i in range(len(profile.sample_type))}
    return {
        str(i): classify_value_type(profile.value_type_name(vt))
        for i, vt in enumerate(profile.sample_type)
    }


def overall_aggregation(profile: Profile) -> str:
    classes = {v for v in classify_aggregation(profile).values() if v != AGGREGATION_UNKNOWN}
    if not classes:
        return AGGREGATION_UNKNOWN
    if len(classes) == 1:
        return next(iter(classes))
    return "mixed"


def _label_key(lbl: Label) -> tuple[int, int, int, int]:
    return (lbl.key, lbl.str, lbl.num, lbl.num_unit)


def _location_key_lines(lines: tuple[Line, ...]) -> tuple[tuple[int, int, int], ...]:
    return tuple((ln.function_id, ln.line, ln.column) for ln in lines)


def canonicalize(profile: Profile, fold_duplicates: bool = True) -> tuple[Profile, dict[str, Any]]:
    str_count = len(profile.string_table)
    sorted_strings = sorted(set(profile.string_table) | {""})
    str_remap = {text: i for i, text in enumerate(sorted_strings)}

    def rmap(idx: int) -> int:
        if 0 <= idx < str_count:
            return str_remap[profile.string_table[idx]]
        return 0

    sample_types = [ValueType(type=rmap(vt.type), unit=rmap(vt.unit)) for vt in profile.sample_type]
    period_type = (
        ValueType(type=rmap(profile.period_type.type), unit=rmap(profile.period_type.unit))
        if profile.period_type is not None
        else None
    )

    mapping_keys = sorted(
        {
            (
                m.start,
                m.limit,
                m.offset,
                rmap(m.file),
                rmap(m.build_id),
                m.has_functions,
                m.has_filenames,
                m.has_line_numbers,
                m.has_inline_frames,
            )
            for m in profile.mapping
        }
    )
    mapping_remap = {key: i + 1 for i, key in enumerate(mapping_keys)}
    orig_mapping_keys = {
        m.id: (
            m.start,
            m.limit,
            m.offset,
            rmap(m.file),
            rmap(m.build_id),
            m.has_functions,
            m.has_filenames,
            m.has_line_numbers,
            m.has_inline_frames,
        )
        for m in profile.mapping
    }
    new_mappings = [
        Mapping(
            id=mapping_remap[key],
            start=key[0],
            limit=key[1],
            offset=key[2],
            file=key[3],
            build_id=key[4],
            has_functions=key[5],
            has_filenames=key[6],
            has_line_numbers=key[7],
            has_inline_frames=key[8],
        )
        for key in mapping_keys
    ]

    function_keys = sorted(
        {
            (rmap(fn.name), rmap(fn.system_name), rmap(fn.filename), fn.start_line)
            for fn in profile.function
        }
    )
    function_remap = {key: i + 1 for i, key in enumerate(function_keys)}
    orig_function_keys = {
        fn.id: (rmap(fn.name), rmap(fn.system_name), rmap(fn.filename), fn.start_line)
        for fn in profile.function
    }
    new_functions = [
        Function(
            id=function_remap[key],
            name=key[0],
            system_name=key[1],
            filename=key[2],
            start_line=key[3],
        )
        for key in function_keys
    ]

    orig_location_keys: dict[int, tuple[Any, ...]] = {}
    for loc in profile.location:
        mapping_id = mapping_remap.get(orig_mapping_keys.get(loc.mapping_id, ()), 0)
        lines = tuple(
            Line(
                function_id=function_remap.get(orig_function_keys.get(ln.function_id, ()), 0),
                line=ln.line,
                column=ln.column,
            )
            for ln in loc.line
        )
        orig_location_keys[loc.id] = (mapping_id, loc.address, lines, loc.is_folded)
    location_keys = sorted(
        set(orig_location_keys.values()),
        key=lambda k: (k[0], k[1], _location_key_lines(k[2]), k[3]),
    )
    location_remap = {key: i + 1 for i, key in enumerate(location_keys)}
    new_locations = [
        Location(
            id=location_remap[key], mapping_id=key[0], address=key[1], line=key[2], is_folded=key[3]
        )
        for key in location_keys
    ]

    folded_samples: dict[tuple[Any, ...], Sample] = {}
    folded_count = 0
    for sample in profile.sample:
        loc_ids = tuple(
            location_remap.get(orig_location_keys.get(lid, ()), 0) for lid in sample.location_id
        )
        labels = tuple(
            sorted(
                (
                    Label(
                        key=rmap(lbl.key),
                        str=rmap(lbl.str),
                        num=lbl.num,
                        num_unit=rmap(lbl.num_unit),
                    )
                    for lbl in sample.label
                ),
                key=_label_key,
            )
        )
        key = (loc_ids, labels)
        if fold_duplicates and key in folded_samples:
            prev = folded_samples[key]
            summed = (
                tuple(a + b for a, b in zip(prev.value, sample.value, strict=True))
                if len(prev.value) == len(sample.value)
                else prev.value
            )
            folded_samples[key] = Sample(location_id=loc_ids, value=summed, label=labels)
            folded_count += 1
        elif key not in folded_samples:
            folded_samples[key] = Sample(location_id=loc_ids, value=sample.value, label=labels)
    sample_keys = sorted(
        folded_samples,
        key=lambda k: (k[0], tuple(_label_key(lbl) for lbl in k[1])),
    )
    canonical = Profile(
        sample_type=sample_types,
        sample=[folded_samples[key] for key in sample_keys],
        mapping=new_mappings,
        location=new_locations,
        function=new_functions,
        string_table=sorted_strings,
        drop_frames=rmap(profile.drop_frames),
        keep_frames=rmap(profile.keep_frames),
        time_nanos=profile.time_nanos,
        duration_nanos=profile.duration_nanos,
        period_type=period_type,
        period=profile.period,
        comment=sorted({rmap(idx) for idx in profile.comment}),
        default_sample_type=profile.default_sample_type,
    )
    stats = {
        "folded_duplicate_samples": folded_count,
        "sample_count_before": len(profile.sample),
        "sample_count_after": len(canonical.sample),
        "string_count_before": str_count,
        "string_count_after": len(canonical.string_table),
        "aggregation": overall_aggregation(profile),
    }
    return canonical, stats


def canonical_digest(profile: Profile, fold_duplicates: bool = True) -> str:
    canonical, _ = canonicalize(profile, fold_duplicates)
    return hashlib.sha256(encode_profile(canonical)).hexdigest()


def stack_totals(profile: Profile, value_index: int = 0) -> dict[tuple[str, ...], int]:
    totals: dict[tuple[str, ...], int] = {}
    for sample in profile.sample:
        if not (0 <= value_index < len(sample.value)):
            continue
        stack = profile.canonical_stack(sample)
        totals[stack] = totals.get(stack, 0) + sample.value[value_index]
    return totals


def diff_stacks(
    baseline: Profile,
    candidate: Profile,
    value_index: int = 0,
    regression_pct: float = 25.0,
    top_n: int = 10,
) -> list[dict[str, Any]]:
    base = stack_totals(baseline, value_index)
    cand = stack_totals(candidate, value_index)
    changes: list[dict[str, Any]] = []
    for stack in sorted(set(base) | set(cand)):
        before = base.get(stack, 0)
        after = cand.get(stack, 0)
        delta = after - before
        pct = (delta * 100.0 / before) if before > 0 else (100.0 if after > 0 else 0.0)
        if delta > 0 and pct >= regression_pct:
            changes.append(
                {
                    "stack": list(stack),
                    "baseline_value": before,
                    "candidate_value": after,
                    "delta": delta,
                    "change_pct": round(pct, 2),
                }
            )
    changes.sort(key=lambda row: (-row["delta"], -row["candidate_value"], row["stack"]))
    return changes[:top_n]
