"""Source-code scanner extracting environment variable references from Python and JS/TS."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path

IGNORED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    "dist",
    "build",
    ".next",
}

JS_EXTENSIONS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}

_JS_ENV_PATTERNS = (
    re.compile(r"\bprocess\.env\.([A-Za-z_][A-Za-z0-9_]*)\b"),
    re.compile(r"\bprocess\.env\[['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]\]"),
    re.compile(r"\bimport\.meta\.env\.([A-Za-z_][A-Za-z0-9_]*)\b"),
    re.compile(r"\bDeno\.env\.get\(\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]\s*\)"),
)


@dataclass(frozen=True)
class CodeReference:
    key: str
    path: str
    line: int


def _extract_str_constant(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _is_env_mapping(node: ast.AST) -> bool:
    if isinstance(node, ast.Attribute):
        return isinstance(node.value, ast.Name) and node.value.id == "os" and node.attr == "environ"
    return isinstance(node, ast.Name) and node.id == "environ"


def _is_getenv_call(func: ast.AST) -> bool:
    if isinstance(func, ast.Attribute):
        if func.attr == "getenv" and isinstance(func.value, ast.Name) and func.value.id == "os":
            return True
        if func.attr in {"get", "pop"} and _is_env_mapping(func.value):
            return True
    elif isinstance(func, ast.Name) and func.id == "getenv":
        return True
    return False


def scan_python_file(path: Path, rel_path: str) -> list[CodeReference]:
    """Extract env var keys from a Python file using AST inspection."""
    source = path.read_text(encoding="utf-8", errors="ignore")
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError:
        return []

    refs: list[CodeReference] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Subscript) and _is_env_mapping(node.value):
            key = _extract_str_constant(node.slice)
            if key:
                refs.append(CodeReference(key=key, path=rel_path, line=node.lineno))
        elif isinstance(node, ast.Call) and _is_getenv_call(node.func) and node.args:
            key = _extract_str_constant(node.args[0])
            if key:
                refs.append(CodeReference(key=key, path=rel_path, line=node.lineno))
    return refs


def scan_js_file(path: Path, rel_path: str) -> list[CodeReference]:
    """Extract env var keys from JS/TS source files."""
    refs: list[CodeReference] = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
            continue
        for pat in _JS_ENV_PATTERNS:
            for match in pat.finditer(line):
                refs.append(CodeReference(key=match.group(1), path=rel_path, line=lineno))
    return refs


def scan_repository(root: Path) -> dict[str, list[CodeReference]]:
    """Walk repository under `root` and return mapping of ENV_KEY -> list of CodeReference."""
    refs_by_key: dict[str, list[CodeReference]] = {}
    root = root.resolve()

    def _walk(directory: Path) -> None:
        for entry in sorted(directory.iterdir(), key=lambda p: p.name):
            if entry.is_dir():
                if entry.name in IGNORED_DIRS:
                    continue
                _walk(entry)
                continue
            rel = str(entry.relative_to(root))
            found: list[CodeReference] = []
            if entry.suffix == ".py":
                found = scan_python_file(entry, rel)
            elif entry.suffix in JS_EXTENSIONS:
                found = scan_js_file(entry, rel)
            for ref in found:
                refs_by_key.setdefault(ref.key, []).append(ref)

    if root.exists():
        _walk(root)
    return refs_by_key
