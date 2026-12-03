"""Secret leak detector for .env.example and template files."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

from env_drift_guard.parser import ParsedEnvFile

SECRET_PREFIX_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"^AKIA[0-9A-Z]{16}$")),
    ("github_token", re.compile(r"^(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}$")),
    ("github_pat", re.compile(r"^github_pat_[A-Za-z0-9_]{20,}$")),
    ("stripe_live_key", re.compile(r"^sk_live_[A-Za-z0-9]{16,}$")),
    ("google_api_key", re.compile(r"^AIza[0-9A-Za-z\-_]{25,}$")),
    ("slack_token", re.compile(r"^xox[baprs]-[A-Za-z0-9-]{16,}$")),
    ("private_key_pem", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
)

PLACEHOLDER_HINTS = (
    "example",
    "placeholder",
    "changeme",
    "change-me",
    "replace",
    "your_",
    "your-",
    "dummy",
    "sample",
    "test",
    "localhost",
    "127.0.0.1",
)

SAFE_LITERALS = {"true", "false", "development", "production", "staging", "info", "debug", "warning", "error"}


@dataclass(frozen=True)
class SecretFinding:
    key: str
    line: int
    reason: str


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _looks_like_placeholder(value: str) -> bool:
    lower = value.lower().strip()
    if not lower or lower in SAFE_LITERALS:
        return True
    if lower.startswith("<") and lower.endswith(">"):
        return True
    if lower.startswith("${") and lower.endswith("}"):
        return True
    if any(hint in lower for hint in PLACEHOLDER_HINTS):
        return True
    if lower.isdigit():
        return True
    return False


def detect_example_secrets(parsed_example: ParsedEnvFile) -> list[SecretFinding]:
    """Flag potential real credentials left inside a template .env.example file."""
    findings: list[SecretFinding] = []
    for key, entry in parsed_example.entries.items():
        val = entry.value.strip()
        if not val or _looks_like_placeholder(val):
            continue

        matched_rule = None
        for rule_name, pattern in SECRET_PREFIX_RULES:
            if pattern.search(val):
                matched_rule = rule_name
                break
        if matched_rule:
            findings.append(
                SecretFinding(
                    key=key,
                    line=entry.line,
                    reason=f"matches {matched_rule} pattern in template file",
                )
            )
            continue

        # Flag high-entropy single-token strings (>=24 chars, no spaces, not URL)
        if (
            len(val) >= 24
            and " " not in val
            and "://" not in val
            and shannon_entropy(val) >= 3.8
        ):
            findings.append(
                SecretFinding(
                    key=key,
                    line=entry.line,
                    reason="high-entropy credential-like value in template file",
                )
            )
    return findings
