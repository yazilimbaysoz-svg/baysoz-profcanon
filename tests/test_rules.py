"""Baysöz Labs <baysozlabs@proton.me> — conformance rule tests for baysoz-profcanon."""

import pytest

from baysoz_profcanon.pprof_wire import decode_profile
from baysoz_profcanon.rules import RULE_CATALOG, analyze, compare
from baysoz_profcanon.witnesses import build_witness


def _rules(name: str, **kwargs) -> set[str]:
    parsed = decode_profile(build_witness(name), name)
    if parsed.profile is None:
        return {f.rule_id for f in parsed.findings}
    return {f.rule_id for f in analyze(parsed.profile, **kwargs)}


def test_clean_witnesses_have_zero_findings():
    assert _rules("clean_cpu") == set()
    assert _rules("clean_heap") == set()
    assert _rules("baseline_cpu") == set()


@pytest.mark.parametrize(
    ("witness", "expected", "kwargs"),
    [
        ("missing_sample_type", "PROF002", {}),
        ("bad_period_type", "PROF003", {}),
        ("truncated_wire", "PROF001", {}),
        ("corrupt_gzip", "PROF001", {}),
        ("zip_bomb", "PROF001", {}),
        ("out_of_range_indices", "PROF006", {}),
        ("mixed_aggregation", "PROF023", {}),
        ("label_cardinality", "PROF019", {}),
        ("pii_labels", "PROF020", {}),
        ("duplicate_stacks", "PROF022", {}),
        ("mapping_overlap", "PROF013", {}),
        ("negative_values", "PROF008", {}),
        ("over_max_nodes", "PROF024", {"max_nodes": 500}),
        ("wire_unknown_field", "PROF025", {}),
        ("label_enum_violation", "PROF018", {}),
        ("unresolved_frames", "PROF017", {}),
    ],
)
def test_adversarial_witness_triggers_expected_rule(witness, expected, kwargs):
    assert expected in _rules(witness, **kwargs)


def test_out_of_range_indices_trigger_all_reference_rules():
    found = _rules("out_of_range_indices")
    assert {"PROF006", "PROF010", "PROF011"} <= found


def test_negative_values_trigger_arithmetic_and_semantics_rules():
    found = _rules("negative_values")
    assert {"PROF008", "PROF023"} <= found


def test_max_nodes_threshold_is_configurable():
    assert "PROF024" not in _rules("over_max_nodes", max_nodes=3000)
    assert "PROF024" in _rules("over_max_nodes", max_nodes=500)


def test_cardinality_threshold_is_configurable():
    assert "PROF019" not in _rules("label_cardinality", cardinality_threshold=80)
    assert "PROF019" in _rules("label_cardinality", cardinality_threshold=16)


def test_expected_aggregation_gate():
    assert "PROF023" in _rules("clean_cpu", expected_aggregation="cumulative")
    assert "PROF023" not in _rules("clean_cpu", expected_aggregation="delta")
    assert "PROF023" not in _rules("clean_heap", expected_aggregation="cumulative")


def test_diff_detects_regression_and_clean_baseline():
    baseline = decode_profile(build_witness("baseline_cpu")).profile
    regressed = decode_profile(build_witness("regressed_cpu")).profile
    assert compare(baseline, baseline) == []
    findings = compare(baseline, regressed, regression_pct=25.0)
    assert [f.rule_id for f in findings] == ["PROF102"]
    assert findings[0].evidence["hotspots"]
    assert compare(baseline, regressed, regression_pct=500.0) == []


def test_diff_detects_schema_incompatibility():
    baseline = decode_profile(build_witness("clean_cpu")).profile
    heap = decode_profile(build_witness("clean_heap")).profile
    findings = compare(baseline, heap)
    assert [f.rule_id for f in findings] == ["PROF101"]


def test_rule_catalog_has_cwe_and_remediation():
    assert len(RULE_CATALOG) >= 28
    for rule_id, spec in RULE_CATALOG.items():
        assert rule_id.startswith("PROF")
        assert spec.cwe.startswith("CWE-")
        assert spec.remediation
