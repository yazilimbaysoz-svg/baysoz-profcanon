"""Baysöz Labs <baysozlabs@proton.me> — SARIF report tests for baysoz-profcanon."""

from baysoz_profcanon.model import ATTRIBUTION
from baysoz_profcanon.pprof_wire import decode_profile
from baysoz_profcanon.rules import analyze
from baysoz_profcanon.sarif import SARIF_VERSION, build_sarif
from baysoz_profcanon.witnesses import build_witness


def test_sarif_structure_and_attribution():
    sarif = build_sarif([], source="clean_cpu.pprof.gz", version="1.0.0")
    assert sarif["version"] == SARIF_VERSION
    assert sarif["$schema"].endswith("sarif-2.1.0.json")
    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "baysoz-profcanon"
    assert driver["organization"] == "Baysöz Labs"
    assert ATTRIBUTION in driver["properties"]["attribution"]
    assert run["invocations"][0]["executionSuccessful"] is True
    assert run["results"] == []
    assert len(driver["rules"]) >= 28


def test_sarif_results_carry_evidence_and_cwe():
    parsed = decode_profile(build_witness("pii_labels"), "pii.pprof.gz")
    findings = analyze(parsed.profile)
    sarif = build_sarif(findings, source="pii.pprof.gz", version="1.0.0")
    results = sarif["runs"][0]["results"]
    assert results
    pii = next(r for r in results if r["ruleId"] == "PROF020")
    assert pii["level"] == "warning"
    assert pii["properties"]["cwe"] == "CWE-200"
    assert pii["properties"]["evidence"]["examples"]
    assert pii["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "pii.pprof.gz"


def test_sarif_parse_finding_has_byte_offset():
    parsed = decode_profile(build_witness("truncated_wire"), "truncated.pprof.gz")
    sarif = build_sarif(
        list(parsed.findings),
        source="truncated.pprof.gz",
        version="1.0.0",
        invocation_successful=False,
    )
    loc = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert "byteOffset" in loc["region"]
    assert sarif["runs"][0]["invocations"][0]["executionSuccessful"] is False
