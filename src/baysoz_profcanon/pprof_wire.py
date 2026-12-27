"""Baysöz Labs <baysozlabs@proton.me> — bounded proto2 wire codec for pprof profile.proto."""

from __future__ import annotations

import gzip
import io
import struct
import zlib
from typing import Any, Iterator

from .model import (
    Finding,
    Function,
    Label,
    Line,
    Location,
    Mapping,
    ParseResult,
    Profile,
    Sample,
    ValueType,
)

MAX_RAW_BYTES = 64 * 1024 * 1024
MAX_DECOMPRESSED_BYTES = 32 * 1024 * 1024
GZIP_MAGIC = bytes((0x1F, 0x8B))
MASK64 = (1 << 64) - 1

WIRE_VARINT = 0
WIRE_FIXED64 = 1
WIRE_LEN = 2
WIRE_FIXED32 = 5


class PprofDecodeError(Exception):
    def __init__(self, message: str, offset: int = 0) -> None:
        super().__init__(message)
        self.message = message
        self.offset = offset


def encode_varint(value: int) -> bytes:
    if value < 0:
        value &= MASK64
    out = bytearray()
    while value >= 0x80:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def decode_varint(buf: bytes, pos: int) -> tuple[int, int]:
    result = 0
    for shift in range(0, 70, 7):
        if pos >= len(buf):
            raise PprofDecodeError("truncated varint", pos)
        byte = buf[pos]
        pos += 1
        if shift == 63 and byte > 1:
            raise PprofDecodeError("varint overflows 64 bits", pos - 1)
        result |= (byte & 0x7F) << shift
        if byte < 0x80:
            return result, pos
    raise PprofDecodeError("varint exceeds 10 bytes", pos)


def _to_i64(value: int) -> int:
    value &= MASK64
    return value - (1 << 64) if value >= (1 << 63) else value


def _decode_fields(buf: bytes, base_offset: int = 0) -> Iterator[tuple[int, int, Any]]:
    pos = 0
    end = len(buf)
    while pos < end:
        tag_pos = pos
        tag, pos = decode_varint(buf, pos)
        field_no = tag >> 3
        wire_type = tag & 0x07
        if field_no < 1 or field_no > 536870911:
            raise PprofDecodeError("invalid protobuf field number", base_offset + tag_pos)
        if wire_type in (3, 4):
            raise PprofDecodeError(
                "protobuf groups are not permitted in pprof", base_offset + tag_pos
            )
        if wire_type not in (WIRE_VARINT, WIRE_FIXED64, WIRE_LEN, WIRE_FIXED32):
            raise PprofDecodeError("invalid protobuf wire type", base_offset + tag_pos)
        if wire_type == WIRE_VARINT:
            value, pos = decode_varint(buf, pos)
        elif wire_type == WIRE_FIXED64:
            if pos + 8 > end:
                raise PprofDecodeError("truncated fixed64", base_offset + pos)
            value = struct.unpack_from("<Q", buf, pos)[0]
            pos += 8
        elif wire_type == WIRE_FIXED32:
            if pos + 4 > end:
                raise PprofDecodeError("truncated fixed32", base_offset + pos)
            value = struct.unpack_from("<I", buf, pos)[0]
            pos += 4
        else:
            length, pos = decode_varint(buf, pos)
            if length > end - pos:
                raise PprofDecodeError(
                    "length-delimited field exceeds buffer", base_offset + tag_pos
                )
            value = buf[pos : pos + length]
            pos += length
        yield field_no, wire_type, value


def _packed_varints(data: bytes, offset: int) -> list[int]:
    out: list[int] = []
    pos = 0
    while pos < len(data):
        value, pos = decode_varint(data, pos)
        out.append(value)
    if not out:
        raise PprofDecodeError("empty packed repeated field", offset)
    return out


def _repeated_numbers(
    fields: list[tuple[int, int, Any]], field_no: int, signed: bool, offset: int
) -> list[int]:
    out: list[int] = []
    for no, wire_type, value in fields:
        if no != field_no:
            continue
        if wire_type == WIRE_VARINT:
            out.append(_to_i64(value) if signed else value & MASK64)
        elif wire_type == WIRE_LEN:
            if not isinstance(value, bytes):
                raise PprofDecodeError("invalid packed field", offset)
            for item in _packed_varints(value, offset):
                out.append(_to_i64(item) if signed else item & MASK64)
        else:
            raise PprofDecodeError("wrong wire type for repeated numeric field", offset)
    return out


def _repeated_messages(
    fields: list[tuple[int, int, Any]], field_no: int, decoder: Any, offset: int
) -> list[Any]:
    out: list[Any] = []
    for no, wire_type, value in fields:
        if no != field_no:
            continue
        if wire_type != WIRE_LEN or not isinstance(value, bytes):
            raise PprofDecodeError("wrong wire type for message field", offset)
        out.append(decoder(value))
    return out


def _text(data: bytes, offset: int) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PprofDecodeError(f"invalid UTF-8 in string_table: {exc.reason}", offset) from None


def _decode_value_type(data: bytes) -> ValueType:
    fields = list(_decode_fields(data))
    vt_type = 0
    vt_unit = 0
    for no, wire_type, value in fields:
        if no in (1, 2):
            if wire_type != WIRE_VARINT:
                raise PprofDecodeError("wrong wire type in ValueType")
            if no == 1:
                vt_type = _to_i64(value)
            else:
                vt_unit = _to_i64(value)
    return ValueType(type=vt_type, unit=vt_unit)


def _decode_label(data: bytes) -> Label:
    fields = list(_decode_fields(data))
    key = str_val = num = num_unit = 0
    for no, wire_type, value in fields:
        if wire_type != WIRE_VARINT:
            raise PprofDecodeError("wrong wire type in Label")
        if no == 1:
            key = _to_i64(value)
        elif no == 2:
            str_val = _to_i64(value)
        elif no == 3:
            num = _to_i64(value)
        elif no == 4:
            num_unit = _to_i64(value)
    return Label(key=key, str=str_val, num=num, num_unit=num_unit)


def _decode_sample(data: bytes) -> Sample:
    fields = list(_decode_fields(data))
    location_ids = _repeated_numbers(fields, 1, False, 0)
    values = _repeated_numbers(fields, 2, True, 0)
    labels = _repeated_messages(fields, 3, _decode_label, 0)
    return Sample(location_id=tuple(location_ids), value=tuple(values), label=tuple(labels))


def _decode_mapping(data: bytes) -> Mapping:
    fields = list(_decode_fields(data))
    vals: dict[int, int] = {}
    flags: dict[int, bool] = {}
    for no, wire_type, value in fields:
        if 1 <= no <= 6:
            if wire_type != WIRE_VARINT:
                raise PprofDecodeError("wrong wire type in Mapping")
            vals[no] = value & MASK64
        elif 7 <= no <= 10:
            if wire_type != WIRE_VARINT:
                raise PprofDecodeError("wrong wire type in Mapping flag")
            flags[no] = value != 0
    return Mapping(
        id=vals.get(1, 0),
        start=vals.get(2, 0),
        limit=vals.get(3, 0),
        offset=vals.get(4, 0),
        file=vals.get(5, 0),
        build_id=vals.get(6, 0),
        has_functions=flags.get(7, False),
        has_filenames=flags.get(8, False),
        has_line_numbers=flags.get(9, False),
        has_inline_frames=flags.get(10, False),
    )


def _decode_line(data: bytes) -> Line:
    fields = list(_decode_fields(data))
    function_id = line = column = 0
    for no, wire_type, value in fields:
        if wire_type != WIRE_VARINT:
            raise PprofDecodeError("wrong wire type in Line")
        if no == 1:
            function_id = value & MASK64
        elif no == 2:
            line = _to_i64(value)
        elif no == 3:
            column = _to_i64(value)
    return Line(function_id=function_id, line=line, column=column)


def _decode_location(data: bytes) -> Location:
    fields = list(_decode_fields(data))
    loc_id = mapping_id = address = 0
    is_folded = False
    lines: list[Line] = []
    for no, wire_type, value in fields:
        if no == 4:
            if wire_type != WIRE_LEN or not isinstance(value, bytes):
                raise PprofDecodeError("wrong wire type in Location.line")
            lines.append(_decode_line(value))
        elif wire_type == WIRE_VARINT:
            if no == 1:
                loc_id = value & MASK64
            elif no == 2:
                mapping_id = value & MASK64
            elif no == 3:
                address = value & MASK64
            elif no == 5:
                is_folded = value != 0
        else:
            raise PprofDecodeError("wrong wire type in Location")
    return Location(
        id=loc_id,
        mapping_id=mapping_id,
        address=address,
        line=tuple(lines),
        is_folded=is_folded,
    )


def _decode_function(data: bytes) -> Function:
    fields = list(_decode_fields(data))
    fn_id = name = system_name = filename = start_line = 0
    for no, wire_type, value in fields:
        if wire_type != WIRE_VARINT:
            raise PprofDecodeError("wrong wire type in Function")
        if no == 1:
            fn_id = value & MASK64
        elif no == 2:
            name = _to_i64(value)
        elif no == 3:
            system_name = _to_i64(value)
        elif no == 4:
            filename = _to_i64(value)
        elif no == 5:
            start_line = _to_i64(value)
    return Function(
        id=fn_id, name=name, system_name=system_name, filename=filename, start_line=start_line
    )


def gunzip_bounded(data: bytes) -> bytes:
    if len(data) > MAX_RAW_BYTES:
        raise PprofDecodeError("compressed input exceeds size limit", 0)
    decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        out = decomp.decompress(data, MAX_DECOMPRESSED_BYTES + 1)
    except zlib.error as exc:
        raise PprofDecodeError(f"invalid gzip stream: {exc}", 0) from None
    if len(out) > MAX_DECOMPRESSED_BYTES:
        raise PprofDecodeError("decompressed payload exceeds safety limit", 0)
    out += decomp.flush(MAX_DECOMPRESSED_BYTES + 1 - len(out))
    if not decomp.eof:
        raise PprofDecodeError("truncated gzip stream", 0)
    if decomp.unused_data:
        raise PprofDecodeError("trailing bytes after gzip stream", 0)
    return out


def gzip_deterministic(data: bytes) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, compresslevel=9, mtime=0) as stream:
        stream.write(data)
    return buf.getvalue()


def decode_profile(data: bytes, source: str = "<input>") -> ParseResult:
    compressed = data.startswith(GZIP_MAGIC)
    try:
        if compressed:
            payload = gunzip_bounded(data)
        else:
            if len(data) > MAX_DECOMPRESSED_BYTES:
                raise PprofDecodeError("raw payload exceeds safety limit", 0)
            payload = data
        if not payload:
            raise PprofDecodeError("empty pprof protobuf payload", 0)
        fields = list(_decode_fields(payload))
    except PprofDecodeError as exc:
        finding = Finding(
            rule_id="PROF001",
            severity="error",
            title="Malformed pprof protobuf or gzip container",
            message=f"{source}: {exc.message} (byte offset {exc.offset})",
            remediation="Regenerate the pprof payload with a conformant profiler and verify gzip integrity.",
            cwe="CWE-20",
            tags=("wire-format", "adversarial-input"),
            evidence={"offset": exc.offset, "reason": exc.message, "compressed": compressed},
            byte_offset=exc.offset,
            byte_length=1,
        )
        return ParseResult(None, (finding,), len(data), 0, compressed, exc.message)

    known_profile = set(range(1, 15))
    unknown: dict[str, int] = {}
    singular: dict[int, int] = {}
    sample_type: list[ValueType] = []
    samples: list[Sample] = []
    mappings: list[Mapping] = []
    locations: list[Location] = []
    functions: list[Function] = []
    string_table: list[str] = []
    period_type: ValueType | None = None
    period = 0
    drop_frames = keep_frames = time_nanos = duration_nanos = default_sample_type = 0
    comments: list[int] = []

    try:
        for no, wire_type, value in fields:
            if no not in known_profile:
                key = f"Profile.field_{no}"
                unknown[key] = unknown.get(key, 0) + 1
                continue
            if no in (1, 11):
                if wire_type != WIRE_LEN or not isinstance(value, bytes):
                    raise PprofDecodeError("wrong wire type for ValueType")
                vt = _decode_value_type(value)
                if no == 1:
                    sample_type.append(vt)
                else:
                    periodic = singular.get(11, 0) + 1
                    singular[11] = periodic
                    if periodic > 1:
                        unknown["Profile.duplicate_period_type"] = periodic
                    period_type = vt
            elif no == 2:
                if wire_type != WIRE_LEN or not isinstance(value, bytes):
                    raise PprofDecodeError("wrong wire type for Sample")
                samples.append(_decode_sample(value))
            elif no == 3:
                if wire_type != WIRE_LEN or not isinstance(value, bytes):
                    raise PprofDecodeError("wrong wire type for Mapping")
                mappings.append(_decode_mapping(value))
            elif no == 4:
                if wire_type != WIRE_LEN or not isinstance(value, bytes):
                    raise PprofDecodeError("wrong wire type for Location")
                locations.append(_decode_location(value))
            elif no == 5:
                if wire_type != WIRE_LEN or not isinstance(value, bytes):
                    raise PprofDecodeError("wrong wire type for Function")
                functions.append(_decode_function(value))
            elif no == 6:
                if wire_type != WIRE_LEN or not isinstance(value, bytes):
                    raise PprofDecodeError("wrong wire type for string_table")
                string_table.append(_text(value, 0))
            elif no == 13:
                if wire_type == WIRE_VARINT:
                    comments.append(_to_i64(value))
                elif wire_type == WIRE_LEN:
                    if not isinstance(value, bytes):
                        raise PprofDecodeError("wrong wire type for comment")
                    comments.extend(_packed_varints(value, 0))
                else:
                    raise PprofDecodeError("wrong wire type for comment")
            elif wire_type == WIRE_VARINT:
                val = _to_i64(value)
                if no == 7:
                    drop_frames = val
                elif no == 8:
                    keep_frames = val
                elif no == 9:
                    time_nanos = val
                elif no == 10:
                    duration_nanos = val
                elif no == 12:
                    period = val
                elif no == 14:
                    default_sample_type = val
            else:
                raise PprofDecodeError("wrong wire type for Profile scalar field")
    except PprofDecodeError as exc:
        finding = Finding(
            rule_id="PROF001",
            severity="error",
            title="Malformed pprof protobuf or gzip container",
            message=f"{source}: {exc.message} (byte offset {exc.offset})",
            remediation="Regenerate the pprof payload with a conformant profiler and verify gzip integrity.",
            cwe="CWE-20",
            tags=("wire-format", "adversarial-input"),
            evidence={"offset": exc.offset, "reason": exc.message, "compressed": compressed},
            byte_offset=exc.offset,
            byte_length=1,
        )
        return ParseResult(None, (finding,), len(data), len(payload), compressed, exc.message)

    profile = Profile(
        sample_type=sample_type,
        sample=samples,
        mapping=mappings,
        location=locations,
        function=functions,
        string_table=string_table,
        drop_frames=drop_frames,
        keep_frames=keep_frames,
        time_nanos=time_nanos,
        duration_nanos=duration_nanos,
        period_type=period_type,
        period=period,
        comment=comments,
        default_sample_type=default_sample_type,
        unknown_fields=unknown,
    )
    return ParseResult(profile, (), len(data), len(payload), compressed)


def _field(no: int, wire_type: int, payload: bytes) -> bytes:
    return encode_varint((no << 3) | wire_type) + payload


def _varint_field(no: int, value: int) -> bytes:
    return _field(no, WIRE_VARINT, encode_varint(value))


def _len_field(no: int, payload: bytes) -> bytes:
    return _field(no, WIRE_LEN, encode_varint(len(payload)) + payload)


def _encode_value_type(vt: ValueType) -> bytes:
    out = b""
    if vt.type:
        out += _varint_field(1, vt.type)
    if vt.unit:
        out += _varint_field(2, vt.unit)
    return out


def _encode_label(lbl: Label) -> bytes:
    out = b""
    if lbl.key:
        out += _varint_field(1, lbl.key)
    if lbl.str:
        out += _varint_field(2, lbl.str)
    if lbl.num:
        out += _varint_field(3, lbl.num)
    if lbl.num_unit:
        out += _varint_field(4, lbl.num_unit)
    return out


def _encode_sample(sample: Sample) -> bytes:
    out = b""
    if sample.location_id:
        out += _len_field(1, b"".join(encode_varint(v) for v in sample.location_id))
    if sample.value:
        out += _len_field(2, b"".join(encode_varint(v) for v in sample.value))
    for lbl in sample.label:
        out += _len_field(3, _encode_label(lbl))
    return out


def _encode_mapping(m: Mapping) -> bytes:
    out = b""
    for no, val in (
        (1, m.id),
        (2, m.start),
        (3, m.limit),
        (4, m.offset),
        (5, m.file),
        (6, m.build_id),
    ):
        if val:
            out += _varint_field(no, val)
    for no, flag in (
        (7, m.has_functions),
        (8, m.has_filenames),
        (9, m.has_line_numbers),
        (10, m.has_inline_frames),
    ):
        if flag:
            out += _varint_field(no, 1)
    return out


def _encode_location(loc: Location) -> bytes:
    out = b""
    if loc.id:
        out += _varint_field(1, loc.id)
    if loc.mapping_id:
        out += _varint_field(2, loc.mapping_id)
    if loc.address:
        out += _varint_field(3, loc.address)
    for ln in loc.line:
        payload = b""
        if ln.function_id:
            payload += _varint_field(1, ln.function_id)
        if ln.line:
            payload += _varint_field(2, ln.line)
        if ln.column:
            payload += _varint_field(3, ln.column)
        out += _len_field(4, payload)
    if loc.is_folded:
        out += _varint_field(5, 1)
    return out


def _encode_function(fn: Function) -> bytes:
    out = b""
    if fn.id:
        out += _varint_field(1, fn.id)
    if fn.name:
        out += _varint_field(2, fn.name)
    if fn.system_name:
        out += _varint_field(3, fn.system_name)
    if fn.filename:
        out += _varint_field(4, fn.filename)
    if fn.start_line:
        out += _varint_field(5, fn.start_line)
    return out


def encode_profile(profile: Profile) -> bytes:
    out = b""
    for vt in profile.sample_type:
        out += _len_field(1, _encode_value_type(vt))
    for sample in profile.sample:
        out += _len_field(2, _encode_sample(sample))
    for mapping in profile.mapping:
        out += _len_field(3, _encode_mapping(mapping))
    for location in profile.location:
        out += _len_field(4, _encode_location(location))
    for function in profile.function:
        out += _len_field(5, _encode_function(function))
    for entry in profile.string_table:
        out += _len_field(6, entry.encode("utf-8"))
    if profile.drop_frames:
        out += _varint_field(7, profile.drop_frames)
    if profile.keep_frames:
        out += _varint_field(8, profile.keep_frames)
    if profile.time_nanos:
        out += _varint_field(9, profile.time_nanos)
    if profile.duration_nanos:
        out += _varint_field(10, profile.duration_nanos)
    if profile.period_type is not None:
        out += _len_field(11, _encode_value_type(profile.period_type))
    if profile.period:
        out += _varint_field(12, profile.period)
    if profile.comment:
        out += _len_field(13, b"".join(encode_varint(v) for v in profile.comment))
    if profile.default_sample_type:
        out += _varint_field(14, profile.default_sample_type)
    return out
