"""Baysöz Labs <baysozlabs@proton.me> — pprof domain model for baysoz-profcanon."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

ATTRIBUTION = "Baysöz Labs <baysozlabs@proton.me>"
PACKAGE_NAME = "baysoz-profcanon"


@dataclass(frozen=True, slots=True)
class ValueType:
    type: int = 0
    unit: int = 0


@dataclass(frozen=True, slots=True)
class Label:
    key: int = 0
    str: int = 0
    num: int = 0
    num_unit: int = 0

    def has_str(self) -> bool:
        return self.str != 0

    def has_num(self) -> bool:
        return self.num != 0 or self.num_unit != 0


@dataclass(frozen=True, slots=True)
class Sample:
    location_id: tuple[int, ...] = ()
    value: tuple[int, ...] = ()
    label: tuple[Label, ...] = ()


@dataclass(frozen=True, slots=True)
class Mapping:
    id: int = 0
    start: int = 0
    limit: int = 0
    offset: int = 0
    file: int = 0
    build_id: int = 0
    has_functions: bool = False
    has_filenames: bool = False
    has_line_numbers: bool = False
    has_inline_frames: bool = False


@dataclass(frozen=True, slots=True)
class Line:
    function_id: int = 0
    line: int = 0
    column: int = 0


@dataclass(frozen=True, slots=True)
class Location:
    id: int = 0
    mapping_id: int = 0
    address: int = 0
    line: tuple[Line, ...] = ()
    is_folded: bool = False


@dataclass(frozen=True, slots=True)
class Function:
    id: int = 0
    name: int = 0
    system_name: int = 0
    filename: int = 0
    start_line: int = 0


@dataclass(slots=True)
class Profile:
    sample_type: list[ValueType] = field(default_factory=list)
    sample: list[Sample] = field(default_factory=list)
    mapping: list[Mapping] = field(default_factory=list)
    location: list[Location] = field(default_factory=list)
    function: list[Function] = field(default_factory=list)
    string_table: list[str] = field(default_factory=list)
    drop_frames: int = 0
    keep_frames: int = 0
    time_nanos: int = 0
    duration_nanos: int = 0
    period_type: ValueType | None = None
    period: int = 0
    comment: list[int] = field(default_factory=list)
    default_sample_type: int = 0
    unknown_fields: dict[str, int] = field(default_factory=dict)

    def string(self, index: int) -> str:
        if 0 <= index < len(self.string_table):
            return self.string_table[index]
        return ""

    def value_type_name(self, vt: ValueType) -> str:
        return f"{self.string(vt.type)}/{self.string(vt.unit)}"

    def canonical_stack(self, sample: Sample) -> tuple[str, ...]:
        locs = {loc.id: loc for loc in self.location}
        funcs = {fn.id: fn for fn in self.function}
        frames: list[str] = []
        for lid in sample.location_id:
            loc = locs.get(lid)
            if loc is None:
                frames.append(f"<invalid-location:{lid}>")
                continue
            if not loc.line:
                frames.append(f"<unresolved:{loc.address:#x}>")
                continue
            for ln in loc.line:
                fn = funcs.get(ln.function_id)
                if fn is None:
                    frames.append(f"<invalid-function:{ln.function_id}>")
                else:
                    frames.append(self.string(fn.name) or "<unnamed>")
        return tuple(frames)


@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    severity: str
    title: str
    message: str
    remediation: str
    cwe: str = ""
    tags: tuple[str, ...] = ()
    evidence: dict[str, Any] = field(default_factory=dict)
    byte_offset: int = 0
    byte_length: int = 0

    def sort_key(self) -> tuple[str, int, str, str]:
        order = {"error": 0, "warning": 1, "note": 2}
        return (self.rule_id, order.get(self.severity, 3), self.message, str(self.evidence))


@dataclass(frozen=True, slots=True)
class ParseResult:
    profile: Profile | None
    findings: tuple[Finding, ...]
    raw_size: int
    decoded_size: int
    compressed: bool
    decode_error: str = ""
