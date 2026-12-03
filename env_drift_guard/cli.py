"""CLI and drift evaluation engine for env-drift-guard."""

from __future__ import annotations

import argparse
import fnmatch
import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from env_drift_guard.parser import parse_env_file, render_sanitized_example
from env_drift_guard.scanner import scan_repository
from env_drift_guard.secrets import SecretFinding, detect_example_secrets


@dataclass
class DriftReport:
    root: str
    env_file: str
    example_file: str
    missing_in_env: list[str]
    missing_in_example: list[str]
    unused_in_code: list[str]
    duplicate_env_keys: list[dict[str, Any]]
    duplicate_example_keys: list[dict[str, Any]]
    example_secret_leaks: list[dict[str, Any]]
    referenced_keys_count: int

    @property
    def has_issues(self) -> bool:
        return any(
            [
                self.missing_in_env,
                self.missing_in_example,
                self.unused_in_code,
                self.duplicate_env_keys,
                self.duplicate_example_keys,
                self.example_secret_leaks,
            ]
        )


def _is_ignored(key: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatchcase(key, pat) for pat in patterns)


def analyze_drift(
    *,
    root: Path,
    env_path: Path,
    example_path: Path,
    ignore_patterns: list[str] | None = None,
) -> DriftReport:
    """Compare code references, .env, and .env.example for drift and leaks."""
    ignores = ignore_patterns or []
    parsed_env = parse_env_file(env_path)
    parsed_example = parse_env_file(example_path)
    code_refs = scan_repository(root)

    env_keys = {k for k in parsed_env.entries if not _is_ignored(k, ignores)}
    example_keys = {k for k in parsed_example.entries if not _is_ignored(k, ignores)}
    code_keys = {k for k in code_refs if not _is_ignored(k, ignores)}

    expected_keys = code_keys | example_keys
    missing_in_env = sorted(expected_keys - env_keys) if env_path.exists() else sorted(expected_keys)
    missing_in_example = sorted((code_keys | env_keys) - example_keys)
    unused_in_code = sorted((env_keys | example_keys) - code_keys)

    secret_findings: list[SecretFinding] = detect_example_secrets(parsed_example)

    return DriftReport(
        root=str(root.resolve()),
        env_file=str(env_path),
        example_file=str(example_path),
        missing_in_env=missing_in_env,
        missing_in_example=missing_in_example,
        unused_in_code=unused_in_code,
        duplicate_env_keys=[{"key": k, "line": ln} for k, ln in parsed_env.duplicates],
        duplicate_example_keys=[{"key": k, "line": ln} for k, ln in parsed_example.duplicates],
        example_secret_leaks=[asdict(item) for item in secret_findings],
        referenced_keys_count=len(code_keys),
    )


def _format_text_report(report: DriftReport) -> str:
    lines = [
        f"Env Drift Report ({report.root})",
        f"Referenced in code: {report.referenced_keys_count} key(s)",
    ]
    sections = [
        ("Missing in .env", report.missing_in_env),
        ("Undocumented in .env.example", report.missing_in_example),
        ("Unused in code", report.unused_in_code),
    ]
    for title, items in sections:
        if items:
            lines.append(f"\n[{title}]")
            lines.extend(f"  - {item}" for item in items)

    if report.duplicate_env_keys:
        lines.append("\n[Duplicate keys in .env]")
        lines.extend(f"  - {d['key']} (line {d['line']})" for d in report.duplicate_env_keys)

    if report.duplicate_example_keys:
        lines.append("\n[Duplicate keys in .env.example]")
        lines.extend(f"  - {d['key']} (line {d['line']})" for d in report.duplicate_example_keys)

    if report.example_secret_leaks:
        lines.append("\n[Secret leak warnings in .env.example]")
        lines.extend(
            f"  - {s['key']} (line {s['line']}): {s['reason']}"
            for s in report.example_secret_leaks
        )

    if not report.has_issues:
        lines.append("\nOK: No drift or template secret leaks detected.")
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="env-drift-guard",
        description="Detect .env / .env.example drift, unused keys, and secret leaks.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    chk = sub.add_parser("check", help="Check repository against .env and .env.example.")
    chk.add_argument("--root", type=Path, default=Path("."))
    chk.add_argument("--env", type=Path, default=None)
    chk.add_argument("--example", type=Path, default=None)
    chk.add_argument("--ignore", action="append", default=[], help="Glob pattern of keys to ignore.")
    chk.add_argument("--format", choices=["text", "json"], default="text")
    chk.add_argument("--strict", action="store_true", help="Exit 1 if any drift or leak is found.")

    sync = sub.add_parser("sync-example", help="Generate sanitized .env.example from .env.")
    sync.add_argument("--env", type=Path, default=Path(".env"))
    sync.add_argument("--output", type=Path, default=Path(".env.example"))

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "sync-example":
        rendered = render_sanitized_example(args.env)
        args.output.write_text(rendered, encoding="utf-8")
        print(f"Wrote sanitized template to {args.output}")
        return 0

    root = args.root
    env_path = args.env if args.env is not None else root / ".env"
    example_path = args.example if args.example is not None else root / ".env.example"
    report = analyze_drift(
        root=root,
        env_path=env_path,
        example_path=example_path,
        ignore_patterns=args.ignore,
    )

    if args.format == "json":
        payload = asdict(report)
        payload["has_issues"] = report.has_issues
        print(json.dumps(payload, indent=2))
    else:
        print(_format_text_report(report))

    if args.strict and report.has_issues:
        return 1
    return 0
