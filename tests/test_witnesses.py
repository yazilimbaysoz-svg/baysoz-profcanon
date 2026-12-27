"""Baysöz Labs <baysozlabs@proton.me> — witness corpus determinism tests."""

import gzip

import pytest

from baysoz_profcanon.witnesses import WITNESS_DESCRIPTIONS, WITNESS_NAMES, build_witness


@pytest.mark.parametrize("name", WITNESS_NAMES)
def test_witness_is_deterministic(name):
    first = build_witness(name)
    assert first == build_witness(name)
    assert len(first) > 0
    assert WITNESS_DESCRIPTIONS[name]


@pytest.mark.parametrize("name", WITNESS_NAMES)
def test_witness_gzip_integrity(name):
    payload = build_witness(name)
    if name == "corrupt_gzip":
        return
    decompressed = gzip.decompress(payload)
    assert len(decompressed) > 0
