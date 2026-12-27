"""Baysöz Labs <baysozlabs@proton.me> — deterministic adversarial pprof witness generator."""

from __future__ import annotations

from dataclasses import replace

from .model import Function, Label, Line, Location, Mapping, Profile, Sample, ValueType
from .pprof_wire import MAX_DECOMPRESSED_BYTES, encode_profile, encode_varint, gzip_deterministic

WITNESS_NAMES: tuple[str, ...] = (
    "clean_cpu",
    "clean_heap",
    "baseline_cpu",
    "regressed_cpu",
    "missing_sample_type",
    "bad_period_type",
    "truncated_wire",
    "corrupt_gzip",
    "zip_bomb",
    "out_of_range_indices",
    "mixed_aggregation",
    "label_cardinality",
    "pii_labels",
    "duplicate_stacks",
    "mapping_overlap",
    "negative_values",
    "over_max_nodes",
    "wire_unknown_field",
    "label_enum_violation",
    "unresolved_frames",
)

WITNESS_DESCRIPTIONS: dict[str, str] = {
    "clean_cpu": "Conformant delta CPU profile with symbols, mappings, and timing",
    "clean_heap": "Conformant cumulative allocation profile with declaration comment",
    "baseline_cpu": "Clean CPU baseline for diff/regression gating",
    "regressed_cpu": "CPU candidate with a 3x hot-stack regression",
    "missing_sample_type": "Profile without ValueType declarations (Parca #3895)",
    "bad_period_type": "Profile with period_type omitted and period=0 (Pyroscope #2104)",
    "truncated_wire": "Valid gzip container with truncated protobuf varint payload",
    "corrupt_gzip": "Invalid gzip header and CRC",
    "zip_bomb": "Bounded decompression bomb exceeding the 32 MiB safety limit",
    "out_of_range_indices": "Dangling string, location, and function indices",
    "mixed_aggregation": "Delta CPU and instantaneous heap gauges in one profile",
    "label_cardinality": "50 distinct request_id label values (Pyroscope #3226/#3037)",
    "pii_labels": "Email and bearer token leaked in profiling labels",
    "duplicate_stacks": "Identical stack/label pairs with different sample values (Parca #1440)",
    "mapping_overlap": "Overlapping executable mapping ranges (Pyroscope #3111)",
    "negative_values": "Negative sample values in a delta profile",
    "over_max_nodes": "2000 samples exceeding configurable node budgets (Pyroscope #5841)",
    "wire_unknown_field": "Unknown protobuf field 99 appended to a valid profile",
    "label_enum_violation": "Duplicate label keys, str+num conflict, and orphan num_unit",
    "unresolved_frames": "Locations with raw addresses and no resolved symbol lines (Parca #4205)",
}


class ProfileBuilder:
    def __init__(self) -> None:
        self.strings: list[str] = [""]
        self.index: dict[str, int] = {"": 0}
        self.profile = Profile()

    def s(self, text: str) -> int:
        if text not in self.index:
            self.index[text] = len(self.strings)
            self.strings.append(text)
        return self.index[text]

    def vt(self, name: str, unit: str) -> ValueType:
        return ValueType(type=self.s(name), unit=self.s(unit))

    def mapping(self, start: int, limit: int, file: str, build_id: str, offset: int = 0) -> int:
        mid = len(self.profile.mapping) + 1
        self.profile.mapping.append(
            Mapping(
                id=mid,
                start=start,
                limit=limit,
                offset=offset,
                file=self.s(file),
                build_id=self.s(build_id),
                has_functions=True,
                has_filenames=True,
                has_line_numbers=True,
            )
        )
        return mid

    def function(self, name: str, filename: str = "src/server.rs") -> int:
        fid = len(self.profile.function) + 1
        self.profile.function.append(
            Function(id=fid, name=self.s(name), system_name=self.s(name), filename=self.s(filename))
        )
        return fid

    def location(self, address: int, mapping_id: int, functions: tuple[int, ...]) -> int:
        lid = len(self.profile.location) + 1
        lines = tuple(Line(function_id=fid, line=10 + idx) for idx, fid in enumerate(functions))
        self.profile.location.append(
            Location(id=lid, mapping_id=mapping_id, address=address, line=lines)
        )
        return lid

    def sample(
        self, locations: tuple[int, ...], values: tuple[int, ...], labels: tuple[Label, ...] = ()
    ) -> None:
        self.profile.sample.append(Sample(location_id=locations, value=values, label=labels))

    def patch_sample(
        self,
        index: int,
        *,
        value: tuple[int, ...] | None = None,
        labels: tuple[Label, ...] | None = None,
    ) -> None:
        sample = self.profile.sample[index]
        self.profile.sample[index] = replace(
            sample,
            value=sample.value if value is None else value,
            label=sample.label if labels is None else labels,
        )

    def finish(self) -> Profile:
        self.profile.string_table = self.strings
        self.profile.time_nanos = 1_766_800_000_000_000_000
        self.profile.duration_nanos = 30_000_000_000
        return self.profile


def _base_cpu(multiplier: int = 1) -> ProfileBuilder:
    b = ProfileBuilder()
    b.profile.sample_type = [b.vt("samples", "count"), b.vt("cpu", "nanoseconds")]
    b.profile.period_type = b.vt("cpu", "nanoseconds")
    b.profile.period = 10_000_000
    mid = b.mapping(0x400000, 0x800000, "/usr/bin/apiserver", "buildid-abc123")
    f_root = b.function("main.main")
    f_http = b.function("net/http.(*conn).serve")
    f_handler = b.function("api.handleRequest")
    f_parse = b.function("json.Unmarshal")
    f_hash = b.function("crypto.sha256.Sum")
    f_db = b.function("db.Query")
    l_root = b.location(0x401000, mid, (f_root,))
    l_http = b.location(0x402000, mid, (f_http,))
    l_handler = b.location(0x403000, mid, (f_handler,))
    l_parse = b.location(0x404000, mid, (f_parse,))
    l_hash = b.location(0x405000, mid, (f_hash,))
    l_db = b.location(0x406000, mid, (f_db,))
    stacks: tuple[tuple[tuple[int, ...], int], ...] = (
        ((l_root, l_http, l_handler), 40),
        ((l_root, l_http, l_handler, l_parse), 25),
        ((l_root, l_http, l_handler, l_parse, l_hash), 18),
        ((l_root, l_http, l_handler, l_db), 12),
        ((l_root, l_http), 5),
    )
    for locations, weight in stacks:
        b.sample(locations, (weight * multiplier, weight * multiplier * 10_000_000))
    b.profile.default_sample_type = 1
    return b


def _base_heap() -> ProfileBuilder:
    b = ProfileBuilder()
    b.profile.sample_type = [
        b.vt("alloc_objects", "count"),
        b.vt("alloc_space", "bytes"),
    ]
    b.profile.period_type = b.vt("space", "bytes")
    b.profile.period = 524_288
    b.profile.comment = [b.s("aggregation=cumulative")]
    mid = b.mapping(0x500000, 0x900000, "/usr/bin/worker", "buildid-heap456")
    f_main = b.function("worker.loop")
    f_alloc = b.function("buffer.New")
    l_main = b.location(0x501000, mid, (f_main,))
    l_alloc = b.location(0x502000, mid, (f_alloc,))
    b.sample((l_main,), (120, 1_572_864))
    b.sample((l_main, l_alloc), (75, 4_718_592))
    return b


def build_witness(name: str) -> bytes:
    if name == "clean_cpu":
        return gzip_deterministic(encode_profile(_base_cpu().finish()))
    if name == "clean_heap":
        return gzip_deterministic(encode_profile(_base_heap().finish()))
    if name == "baseline_cpu":
        return gzip_deterministic(encode_profile(_base_cpu(1).finish()))
    if name == "regressed_cpu":
        b = _base_cpu(1)
        for idx, sample in enumerate(b.profile.sample[:3]):
            b.patch_sample(idx, value=(sample.value[0] * 3, sample.value[1] * 3))
        return gzip_deterministic(encode_profile(b.finish()))
    if name == "missing_sample_type":
        b = _base_cpu()
        b.profile.sample_type = []
        return gzip_deterministic(encode_profile(b.finish()))
    if name == "bad_period_type":
        b = _base_cpu()
        b.profile.period_type = None
        b.profile.period = 0
        return gzip_deterministic(encode_profile(b.finish()))
    if name == "truncated_wire":
        raw = encode_profile(_base_cpu().finish())
        return gzip_deterministic(raw[: len(raw) // 3])
    if name == "corrupt_gzip":
        return bytes((0x1F, 0x8B)) + b"corrupt-payload-not-a-gzip-stream"
    if name == "zip_bomb":
        return gzip_deterministic(bytes(MAX_DECOMPRESSED_BYTES + 1))
    if name == "out_of_range_indices":
        b = _base_cpu()
        b.profile.string_table.append("target")
        bad_str = len(b.profile.string_table) - 1
        b.profile.comment = [9999]
        b.profile.sample.append(
            Sample(
                location_id=(9999,), value=(1, 10_000_000), label=(Label(key=bad_str, str=9999),)
            )
        )
        b.profile.location[0] = Location(
            id=1, mapping_id=1, address=0x401000, line=(Line(function_id=9999, line=1),)
        )
        b.profile.location[1] = Location(
            id=2, mapping_id=1, address=0x402000, line=(Line(function_id=2, line=-7, column=-3),)
        )
        return gzip_deterministic(encode_profile(b.finish()))
    if name == "mixed_aggregation":
        b = _base_cpu()
        b.profile.sample_type.append(b.vt("inuse_space", "bytes"))
        for idx, sample in enumerate(b.profile.sample):
            b.patch_sample(idx, value=(*sample.value, 4096))
        return gzip_deterministic(encode_profile(b.finish()))
    if name == "label_cardinality":
        b = _base_cpu()
        key = b.s("request_id")
        for i in range(50):
            val = b.s(f"req-{i:04d}")
            idx = i % len(b.profile.sample)
            b.patch_sample(idx, labels=(*b.profile.sample[idx].label, Label(key=key, str=val)))
        return gzip_deterministic(encode_profile(b.finish()))
    if name == "pii_labels":
        b = _base_cpu()
        b.patch_sample(
            0,
            labels=(
                *b.profile.sample[0].label,
                Label(key=b.s("user_email"), str=b.s("alice@example.com")),
                Label(
                    key=b.s("authorization"), str=b.s("Bearer synthetic-token-not-a-real-secret")
                ),
            ),
        )
        return gzip_deterministic(encode_profile(b.finish()))
    if name == "duplicate_stacks":
        b = _base_cpu()
        orig = b.profile.sample[0]
        b.sample(orig.location_id, (orig.value[0], orig.value[1]))
        return gzip_deterministic(encode_profile(b.finish()))
    if name == "mapping_overlap":
        b = _base_cpu()
        b.profile.mapping.append(
            Mapping(
                id=2,
                start=0x600000,
                limit=0x900000,
                file=b.s("/usr/lib/libextra.so"),
                build_id=b.s("buildid-extra"),
            )
        )
        return gzip_deterministic(encode_profile(b.finish()))
    if name == "negative_values":
        b = _base_cpu()
        b.patch_sample(0, value=(-5, -50_000_000))
        return gzip_deterministic(encode_profile(b.finish()))
    if name == "over_max_nodes":
        b = _base_cpu()
        base = b.profile.sample[0]
        for i in range(2000):
            b.sample(base.location_id, (1 + (i % 7), 10_000_000))
        return gzip_deterministic(encode_profile(b.finish()))
    if name == "wire_unknown_field":
        raw = encode_profile(_base_cpu().finish())
        unknown_field = encode_varint((99 << 3) | 0) + encode_varint(1)
        return gzip_deterministic(raw + unknown_field)
    if name == "label_enum_violation":
        b = _base_cpu()
        k = b.s("tenant")
        v = b.s("acme")
        unit = b.s("bytes")
        b.patch_sample(
            0,
            labels=(
                *b.profile.sample[0].label,
                Label(key=k, str=v),
                Label(key=k, str=v),
                Label(key=k, str=v, num=42, num_unit=unit),
                Label(key=b.s("orphan_unit"), num_unit=unit),
            ),
        )
        return gzip_deterministic(encode_profile(b.finish()))
    if name == "unresolved_frames":
        b = _base_cpu()
        mid = b.profile.mapping[0].id
        for i in range(20):
            lid = len(b.profile.location) + 1
            b.profile.location.append(
                Location(id=lid, mapping_id=mid, address=0x700000 + i * 16, line=())
            )
            b.sample((lid,), (2, 20_000_000))
        return gzip_deterministic(encode_profile(b.finish()))
    raise ValueError(f"Unknown witness: {name}")
