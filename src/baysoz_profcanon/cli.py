"""Baysöz Labs <baysozlabs@proton.me> — production CLI for baysoz-profcanon."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from .model import ATTRIBUTION, PACKAGE_NAME, Finding, ParseResult
from .pprof_wire import decode_profile, encode_profile, gzip_deterministic
from .rules import analyze, compare
from .sarif import build_sarif
from .semantics import canonical_digest, canonicalize, overall_aggregation
from .textfmt import render_json, render_text
from .witnesses import WITNESS_DESCRIPTIONS, WITNESS_NAMES, build_witness

VERSION = "1.0.0"

_RANK = {"note": 1, "warning": 2, "error": 3}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PACKAGE_NAME,
        description=f"Offline pprof conformance, normalization and adversarial-witness oracle — {ATTRIBUTION}",
        epilog=f"Developed and maintained by {ATTRIBUTION}. No network access, no services.",
    )
    parser.add_argument(
        "--version", action="version", version=f"{PACKAGE_NAME} {VERSION} — {ATTRIBUTION}"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser(
        "check",
        help="Audit a pprof profile and enforce a deterministic CI gate",
        epilog=ATTRIBUTION,
    )
    check.add_argument("profile", help="Path to raw or gzipped pprof profile.proto payload")
    check.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    check.add_argument("--fail-on", choices=("error", "warning", "note", "none"), default="error")
    check.add_argument(
        "--aggregation", choices=("auto", "delta", "cumulative", "instant"), default="auto"
    )
    check.add_argument("--max-nodes", type=int, default=100_000)
    check.add_argument("--cardinality-threshold", type=int, default=16)
    check.add_argument("--baseline", help="Optional baseline pprof profile for regression gating")
    check.add_argument("--regression-pct", type=float, default=25.0)
    check.add_argument("--output", help="Write report to file instead of stdout")
    check.set_defaults(func=_cmd_check)

    norm = sub.add_parser(
        "normalize",
        help="Emit a reproducible canonical pprof or print its SHA-256 identity",
        epilog=ATTRIBUTION,
    )
    norm.add_argument("profile", help="Path to raw or gzipped pprof profile.proto payload")
    norm.add_argument("--out", help="Output path for canonical profile (default: stdout bytes)")
    norm.add_argument("--fold-duplicates", dest="fold", action="store_true", default=True)
    norm.add_argument("--no-fold-duplicates", dest="fold", action="store_false")
    norm.add_argument("--gzip", dest="as_gzip", action="store_true", default=True)
    norm.add_argument("--no-gzip", dest="as_gzip", action="store_false")
    norm.add_argument(
        "--digest-only", action="store_true", help="Print canonical SHA-256 and attribution"
    )
    norm.set_defaults(func=_cmd_normalize)

    diff = sub.add_parser(
        "diff",
        help="Compare two pprof profiles for schema drift and stack-cost regressions",
        epilog=ATTRIBUTION,
    )
    diff.add_argument("baseline", help="Path to baseline pprof profile")
    diff.add_argument("candidate", help="Path to candidate pprof profile")
    diff.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    diff.add_argument("--fail-on", choices=("error", "warning", "note", "none"), default="error")
    diff.add_argument("--regression-pct", type=float, default=25.0)
    diff.add_argument("--output", help="Write report to file instead of stdout")
    diff.set_defaults(func=_cmd_diff)

    wit = sub.add_parser(
        "witness",
        help="Generate deterministic adversarial or clean pprof fixtures",
        epilog=ATTRIBUTION,
    )
    wit.add_argument("name", nargs="?", choices=WITNESS_NAMES, help="Witness fixture name")
    wit.add_argument("--list", action="store_true", help="List all witness fixtures")
    wit.add_argument("--out", help="Write gzipped witness bytes to file")
    wit.set_defaults(func=_cmd_witness)
    return parser


def _load(path: str, label: str) -> ParseResult:
    data = Path(path).read_bytes()
    return decode_profile(data, source=label)


def _gate_passed(findings: list[Finding], fail_on: str) -> bool:
    if fail_on == "none":
        return True
    threshold = _RANK[fail_on]
    return all(_RANK.get(f.severity, 0) < threshold for f in findings)


def _emit(report: str, output: str | None) -> None:
    if output:
        Path(output).write_text(report, encoding="utf-8")
    else:
        sys.stdout.write(report)


def _stats(
    parsed: ParseResult, digest: str, canonical: dict[str, Any] | None = None
) -> dict[str, Any]:
    profile = parsed.profile
    stats: dict[str, Any] = {
        "aggregation": overall_aggregation(profile) if profile else "unknown",
        "samples": len(profile.sample) if profile else 0,
        "locations": len(profile.location) if profile else 0,
        "functions": len(profile.function) if profile else 0,
        "mappings": len(profile.mapping) if profile else 0,
        "compressed": parsed.compressed,
        "raw_size": parsed.raw_size,
        "decoded_size": parsed.decoded_size,
        "canonical_digest": digest,
    }
    if canonical:
        stats["canonical"] = canonical
    return stats


def _cmd_check(args: argparse.Namespace) -> int:
    label = Path(args.profile).name
    parsed = _load(args.profile, label)
    findings: list[Finding] = list(parsed.findings)
    digest = "n/a"
    canonical_stats: dict[str, Any] | None = None
    if parsed.profile is not None:
        canonical, canonical_stats = canonicalize(parsed.profile, fold_duplicates=True)
        digest = canonical_digest(parsed.profile, fold_duplicates=True)
        findings.extend(
            analyze(
                parsed.profile,
                max_nodes=args.max_nodes,
                cardinality_threshold=args.cardinality_threshold,
                expected_aggregation=args.aggregation,
            )
        )
        if args.baseline:
            base = _load(args.baseline, Path(args.baseline).name)
            if base.profile is None:
                findings.extend(base.findings)
            else:
                findings.extend(
                    compare(base.profile, parsed.profile, regression_pct=args.regression_pct)
                )
    findings.sort(key=lambda f: f.sort_key())
    passed = _gate_passed(findings, args.fail_on)
    stats = _stats(parsed, digest, canonical_stats)
    if args.format == "sarif":
        report = (
            json.dumps(
                build_sarif(
                    findings,
                    source=label,
                    version=VERSION,
                    invocation_successful=parsed.profile is not None,
                ),
                indent=2,
                sort_keys=True,
                ensure_ascii=False,
            )
            + "\n"
        )
    elif args.format == "json":
        report = render_json(
            findings, source=label, version=VERSION, stats=stats, gate=args.fail_on, passed=passed
        )
    else:
        report = render_text(
            findings, source=label, version=VERSION, stats=stats, gate=args.fail_on, passed=passed
        )
    _emit(report, args.output)
    return 0 if passed else 1


def _cmd_normalize(args: argparse.Namespace) -> int:
    parsed = _load(args.profile, Path(args.profile).name)
    if parsed.profile is None:
        sys.stderr.write(f"error: {parsed.decode_error} ({ATTRIBUTION})\n")
        return 2
    digest = canonical_digest(parsed.profile, fold_duplicates=args.fold)
    if args.digest_only:
        sys.stdout.write(f"{digest}  {Path(args.profile).name}\nattribution: {ATTRIBUTION}\n")
        return 0
    canonical, stats = canonicalize(parsed.profile, fold_duplicates=args.fold)
    payload = encode_profile(canonical)
    if args.as_gzip:
        payload = gzip_deterministic(payload)
    if args.out:
        Path(args.out).write_bytes(payload)
        sys.stderr.write(
            f"canonical sha256: {digest} | folded: {stats['folded_duplicate_samples']} | {ATTRIBUTION}\n"
        )
    else:
        sys.stdout.buffer.write(payload)
        sys.stderr.write(f"canonical sha256: {digest} | {ATTRIBUTION}\n")
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    base = _load(args.baseline, Path(args.baseline).name)
    cand = _load(args.candidate, Path(args.candidate).name)
    findings: list[Finding] = []
    if base.profile is None:
        findings.extend(base.findings)
    if cand.profile is None:
        findings.extend(cand.findings)
    if base.profile is not None and cand.profile is not None:
        findings.extend(compare(base.profile, cand.profile, regression_pct=args.regression_pct))
    findings.sort(key=lambda f: f.sort_key())
    passed = _gate_passed(findings, args.fail_on)
    stats = {
        "baseline_digest": canonical_digest(base.profile) if base.profile else "n/a",
        "candidate_digest": canonical_digest(cand.profile) if cand.profile else "n/a",
        "regression_pct": args.regression_pct,
    }
    label = f"{Path(args.baseline).name} -> {Path(args.candidate).name}"
    if args.format == "sarif":
        report = (
            json.dumps(
                build_sarif(findings, source=label, version=VERSION),
                indent=2,
                sort_keys=True,
                ensure_ascii=False,
            )
            + "\n"
        )
    elif args.format == "json":
        report = render_json(
            findings, source=label, version=VERSION, stats=stats, gate=args.fail_on, passed=passed
        )
    else:
        report = render_text(
            findings, source=label, version=VERSION, stats=stats, gate=args.fail_on, passed=passed
        )
    _emit(report, args.output)
    return 0 if passed else 1


def _cmd_witness(args: argparse.Namespace) -> int:
    if args.list or args.name is None:
        lines = [f"{PACKAGE_NAME} {VERSION} witness corpus — {ATTRIBUTION}"]
        for name in WITNESS_NAMES:
            lines.append(f"  {name:22s} {WITNESS_DESCRIPTIONS[name]}")
        sys.stdout.write("\n".join(lines) + "\n")
        return 0
    payload = build_witness(args.name)
    if args.out:
        Path(args.out).write_bytes(payload)
        sys.stderr.write(f"wrote {args.name} ({len(payload)} bytes) — {ATTRIBUTION}\n")
    else:
        sys.stdout.buffer.write(payload)
        sys.stderr.write(f"wrote {args.name} ({len(payload)} bytes) — {ATTRIBUTION}\n")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"error: {exc} ({ATTRIBUTION})\n")
        return 2
