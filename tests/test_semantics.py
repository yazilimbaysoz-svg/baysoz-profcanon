"""Baysöz Labs <baysozlabs@proton.me> — semantics and normalization tests."""

from baysoz_profcanon.model import Label, Profile, Sample, ValueType
from baysoz_profcanon.pprof_wire import decode_profile, encode_profile
from baysoz_profcanon.semantics import (
    canonical_digest,
    canonicalize,
    classify_aggregation,
    classify_value_type,
    comment_override,
    diff_stacks,
    overall_aggregation,
)
from baysoz_profcanon.witnesses import ProfileBuilder, build_witness


def test_value_type_classification():
    assert classify_value_type("cpu/nanoseconds") == "delta"
    assert classify_value_type("alloc_space/bytes") == "cumulative"
    assert classify_value_type("inuse_space/bytes") == "instant"
    assert classify_value_type("custom_widget/units") == "unknown"


def test_aggregation_and_comment_override():
    cpu = decode_profile(build_witness("clean_cpu")).profile
    heap = decode_profile(build_witness("clean_heap")).profile
    mixed = decode_profile(build_witness("mixed_aggregation")).profile
    assert overall_aggregation(cpu) == "delta"
    assert overall_aggregation(heap) == "cumulative"
    assert overall_aggregation(mixed) == "mixed"
    assert comment_override(heap) == "cumulative"
    assert classify_aggregation(heap) == {"0": "cumulative", "1": "cumulative"}


def test_canonicalization_idempotence_and_digest():
    profile = decode_profile(build_witness("clean_cpu")).profile
    once, stats = canonicalize(profile)
    twice, _ = canonicalize(once)
    assert encode_profile(once) == encode_profile(twice)
    assert canonical_digest(profile) == canonical_digest(once)
    assert stats["folded_duplicate_samples"] == 0


def test_canonicalization_is_invariant_to_declaration_order():
    b = ProfileBuilder()
    b.profile.sample_type = [b.vt("alloc_objects", "count")]
    b.profile.period_type = b.vt("space", "bytes")
    b.profile.period = 1
    mid = b.mapping(0x1000, 0x2000, "/bin/app", "bid-1")
    f1 = b.function("f1")
    f2 = b.function("f2")
    l1 = b.location(0x1000, mid, (f1,))
    l2 = b.location(0x1010, mid, (f2,))
    b.sample((l1, l2), (7,))
    b.profile.time_nanos = 1234
    one = b.finish()

    c = ProfileBuilder()
    c.profile.sample_type = [c.vt("alloc_objects", "count")]
    c.profile.period_type = c.vt("space", "bytes")
    c.profile.period = 1
    mid2 = c.mapping(0x1000, 0x2000, "/bin/app", "bid-1")
    f2b = c.function("f2")
    f1b = c.function("f1")
    l2b = c.location(0x1010, mid2, (f2b,))
    l1b = c.location(0x1000, mid2, (f1b,))
    c.sample((l1b, l2b), (7,))
    c.profile.time_nanos = 1234
    two = c.finish()

    assert canonical_digest(one) == canonical_digest(two)


def test_duplicate_stack_folding_sums_values():
    profile = Profile(
        sample_type=[ValueType(type=0, unit=0)],
        string_table=["", "samples", "count", "main"],
        sample=(
            Sample(location_id=(1,), value=(3,), label=(Label(key=1, str=0),)),
            Sample(location_id=(1,), value=(4,), label=(Label(key=1, str=0),)),
        ),
        period=1,
        time_nanos=1,
    )
    folded, stats = canonicalize(profile, fold_duplicates=True)
    assert stats["folded_duplicate_samples"] == 1
    assert len(folded.sample) == 1
    assert folded.sample[0].value == (7,)


def test_diff_stacks_returns_sorted_hotspots():
    baseline = decode_profile(build_witness("baseline_cpu")).profile
    candidate = decode_profile(build_witness("regressed_cpu")).profile
    changes = diff_stacks(baseline, candidate, value_index=0, regression_pct=25.0)
    assert changes
    assert changes[0]["delta"] > 0
    assert changes == sorted(changes, key=lambda c: -c["delta"])
