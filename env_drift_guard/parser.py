"""Parser and sanitizer for .env and .env.example files."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

_KEY_RE = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$")


@dataclass(frozen=True)
class EnvEntry:
    key: str
    value: str
    line: int


@dataclass
class ParsedEnvFile:
    path: Path
    entries: dict[str, EnvEntry] = field(default_factory=dict)
    duplicates: list[tuple[str, int]] = field(default_factory=list)
    raw_lines: list[str] = field(default_factory=list)


def _strip_quotes_and_inline_comment(raw_val: str) -> str:
    val = raw_val.strip()
    if not val:
        return ""
    if val[0] in {"'", '"'}:
        quote = val[0]
        for idx in range(1, len(val)):
            if val[idx] == quote and val[idx - 1] != "\\":
                return val[1:idx]
        return val[1:]
    # Strip unquoted inline comments preceded by whitespace
    if " #" in val:
        val = val.split(" #", 1)[0].rstrip()
    return val


def parse_env_file(path: Path) -> ParsedEnvFile:
    """Parse a dotenv file into key->EnvEntry plus duplicate line warnings."""
    parsed = ParsedEnvFile(path=path)
    if not path.exists():
        return parsed

    lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    parsed.raw_lines = lines

    for lineno, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = _KEY_RE.match(stripped)
        if not match:
            continue
        key, raw_val = match.group(1), match.group(2)
        value = _strip_quotes_and_inline_comment(raw_val)
        if key in parsed.entries:
            parsed.duplicates.append((key, lineno))
        parsed.entries[key] = EnvEntry(key=key, value=value, line=lineno)

    return parsed


def render_sanitized_example(env_path: Path, placeholder_overrides: dict[str, str] | None = None) -> str:
    """Generate a sanitized .env.example preserving comments and blank lines."""
    if not env_path.exists():
        return ""
    overrides = placeholder_overrides or {}
    out_lines: list[str] = []
    for raw_line in env_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            out_lines.append(raw_line)
            continue
        match = _KEY_RE.match(stripped)
        if not match:
            out_lines.append(raw_line)
            continue
        key = match.group(1)
        placeholder = overrides.get(key, "")
        out_lines.append(f"{key}={placeholder}")
    return "\n".join(out_lines) + ("\n" if out_lines else "")
