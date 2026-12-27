"""Baysöz Labs <baysozlabs@proton.me> — wire codec tests for baysoz-profcanon."""

import gzip

import pytest

from baysoz_profcanon.pprof_wire import (
    PprofDecodeError,
    decode_profile,
    decode_varint,
    encode_profile,
    encode_varint,
    gzip_deterministic,
)
from baysoz_profcanon.witnesses import build_witness


@pytest.mark.parametrize("value", [0, 1, 127, 128, 16383, 1 << 32, (1 << 64) - 1])
def test_varint_roundtrip(value):
    assert decode_varint(encode_varint(value), 0) == (value, len(encode_varint(value)))


def test_varint_rejects_overflow_and_truncation():
    with pytest.raises(PprofDecodeError):
        decode_varint(bytes((0xFF,) * 11), 0)
    with pytest.raises(PprofDecodeError):
        decode_varint(bytes((0x80,)), 0)


def test_decode_clean_cpu_roundtrip():
    raw = build_witness("clean_cpu")
    parsed = decode_profile(raw, "clean_cpu.pprof.gz")
    assert parsed.decode_error == ""
    assert parsed.profile is not None
    assert parsed.compressed is True
    assert len(parsed.profile.sample_type) == 2
    assert len(parsed.profile.sample) == 5
    assert len(parsed.profile.location) == 6
    assert encode_profile(parsed.profile) == gzip.decompress(raw)
    assert gzip_deterministic(encode_profile(parsed.profile)) == raw


def test_decode_raw_and_gzip_equivalence():
    parsed = decode_profile(build_witness("clean_cpu"))
    raw = gzip.decompress(build_witness("clean_cpu"))
    assert encode_profile(parsed.profile) == raw


def test_corrupt_wire_reports_prof001():
    parsed = decode_profile(build_witness("truncated_wire"), "truncated.pprof.gz")
    assert parsed.profile is None
    assert parsed.decode_error != ""
    assert parsed.findings[0].rule_id == "PROF001"


def test_corrupt_gzip_reports_prof001():
    parsed = decode_profile(build_witness("corrupt_gzip"))
    assert parsed.profile is None
    assert parsed.findings[0].rule_id == "PROF001"


def test_zip_bomb_is_bounded():
    parsed = decode_profile(build_witness("zip_bomb"))
    assert parsed.profile is None
    assert "safety limit" in parsed.decode_error


def test_trailing_gzip_bytes_rejected():
    payload = build_witness("clean_cpu") + b"trailing"
    parsed = decode_profile(payload)
    assert parsed.profile is None
    assert "trailing bytes" in parsed.decode_error


def test_unknown_fields_recorded():
    parsed = decode_profile(build_witness("wire_unknown_field"))
    assert parsed.profile is not None
    assert "Profile.field_99" in parsed.profile.unknown_fields
