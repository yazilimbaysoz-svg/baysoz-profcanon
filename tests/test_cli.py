"""Baysöz Labs <baysozlabs@proton.me> — CLI integration tests for baysoz-profcanon."""

import json

import pytest

from baysoz_profcanon.cli import main
from baysoz_profcanon.model import ATTRIBUTION
from baysoz_profcanon.witnesses import WITNESS_NAMES, build_witness


@pytest.fixture
def corpus(tmp_path):
    paths = {}
    for name in WITNESS_NAMES:
        path = tmp_path / f"{name}.pprof.gz"
        path.write_bytes(build_witness(name))
        paths[name] = str(path)
    return paths


def test_version_and_help_attribute_baysöz_labs(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert "Baysöz Labs <baysozlabs@proton.me>" in out

    with pytest.raises(SystemExit) as exc2:
        main(["--help"])
    assert exc2.value.code == 0
    assert "Baysöz Labs <baysozlabs@proton.me>" in capsys.readouterr().out


def test_check_clean_profile_passes_all_formats(corpus, capsys):
    for fmt in ("text", "json", "sarif"):
        assert main(["check", corpus["clean_cpu"], "--format", fmt]) == 0
        out = capsys.readouterr().out
        assert ATTRIBUTION in out
        if fmt == "json":
            payload = json.loads(out)
            assert payload["passed"] is True
            assert payload["findings"] == []
        elif fmt == "sarif":
            payload = json.loads(out)
            assert payload["runs"][0]["results"] == []


def test_check_adversarial_profile_fails_gate(corpus, capsys):
    assert main(["check", corpus["pii_labels"], "--format", "json", "--fail-on", "warning"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["passed"] is False
    assert "PROF020" in {f["rule_id"] for f in payload["findings"]}


def test_check_fail_on_none_passes_with_findings(corpus):
    assert main(["check", corpus["pii_labels"], "--fail-on", "none"]) == 0


def test_check_missing_file_returns_usage_error(tmp_path):
    assert main(["check", str(tmp_path / "missing.pprof.gz")]) == 2


def test_check_output_file(corpus, tmp_path, capsys):
    report = tmp_path / "report.sarif"
    assert (
        main(["check", corpus["mixed_aggregation"], "--format", "sarif", "--output", str(report)])
        == 1
    )
    payload = json.loads(report.read_text(encoding="utf-8"))
    assert any(r["ruleId"] == "PROF023" for r in payload["runs"][0]["results"])
    assert capsys.readouterr().out == ""


def test_normalize_digest_only_and_canonical_output(corpus, tmp_path, capsys):
    assert main(["normalize", corpus["duplicate_stacks"], "--digest-only"]) == 0
    out = capsys.readouterr().out
    assert ATTRIBUTION in out
    digest = out.splitlines()[0].split()[0]
    dest = tmp_path / "canonical.pprof.gz"
    assert main(["normalize", corpus["duplicate_stacks"], "--out", str(dest)]) == 0
    assert main(["normalize", str(dest), "--out", str(tmp_path / "canonical2.pprof.gz")]) == 0
    assert dest.read_bytes() == (tmp_path / "canonical2.pprof.gz").read_bytes()
    assert main(["normalize", str(dest), "--digest-only"]) == 0
    assert capsys.readouterr().out.splitlines()[0].split()[0] == digest


def test_diff_regression_gate(corpus, capsys):
    assert main(["diff", corpus["baseline_cpu"], corpus["baseline_cpu"]]) == 0
    capsys.readouterr()
    assert main(["diff", corpus["baseline_cpu"], corpus["regressed_cpu"], "--format", "json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert "PROF102" in {f["rule_id"] for f in payload["findings"]}


def test_witness_list_and_generation(corpus, tmp_path, capsys):
    assert main(["witness", "--list"]) == 0
    listing = capsys.readouterr().out
    assert ATTRIBUTION in listing
    assert all(name in listing for name in WITNESS_NAMES)
    dest = tmp_path / "out.pprof.gz"
    assert main(["witness", "clean_heap", "--out", str(dest)]) == 0
    assert dest.read_bytes() == build_witness("clean_heap")
