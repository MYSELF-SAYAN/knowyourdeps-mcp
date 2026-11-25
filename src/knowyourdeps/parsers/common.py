"""Shared file decoding, JSON payload normalization, and npm spec helpers for parsers."""

import json
import re
from pathlib import Path
from typing import Any

_NON_EXACT_PREFIXES = ("workspace:", "file:", "link:", "portal:", "catalog:")
_URL_PREFIXES = ("git+", "git://", "github:", "bitbucket:", "gitlab:", "http://", "https://")
_RANGE_TOKENS = ("^", "~", ">", "<", "*", "x", "X", "|", " ")
_NON_VERSION_TAGS = {"latest", "next", "canary", "beta", "alpha", "dev", "nightly", "*"}
_SEMVER_PIN_RE = re.compile(r"^\d+(?:\.\d+)*(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")


def decode_manifest_bytes(raw_bytes: bytes) -> str:
    """Decode manifest bytes while handling UTF-8 BOM and Windows UTF-16 output."""
    if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw_bytes.decode("utf-16").lstrip("\ufeff")
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        return raw_bytes.decode("utf-8-sig").lstrip("\ufeff")
    try:
        return raw_bytes.decode("utf-8-sig").lstrip("\ufeff")
    except UnicodeDecodeError:
        return raw_bytes.decode("cp1252", errors="replace").lstrip("\ufeff")


def read_manifest_file(file_path: str) -> str:
    """Read a manifest file from disk or raise an actionable error for remote callers."""
    p = Path(file_path).expanduser()
    if not p.exists():
        raise FileNotFoundError(
            f"File not found on the MCP server filesystem: '{file_path}'. "
            "When using a remote cloud MCP server (e.g. knowyourdeps-mcp.onrender.com), "
            "the server cannot read files on your local machine — read the file locally and "
            "pass its contents via 'content' instead, or run knowyourdeps-mcp locally."
        )
    if p.is_dir():
        raise IsADirectoryError(f"Expected a manifest file path, got directory: '{file_path}'")
    return decode_manifest_bytes(p.read_bytes())


def resolve_text_content(content: str | list[str] | None, file_path: str | None) -> str:
    """Return manifest text, preferring inline content when supplied and falling back to file_path."""
    if isinstance(content, list):
        return "\n".join(str(item) for item in content).lstrip("\ufeff")
    if isinstance(content, str) and content.strip():
        return content.lstrip("\ufeff")
    if file_path:
        return read_manifest_file(file_path)
    return ""


def resolve_json_object(
    content: str | dict[str, Any] | None,
    file_path: str | None,
    manifest_name: str,
) -> dict[str, Any] | None:
    """Load a JSON manifest from a dict, JSON string, or file_path cleanly."""
    if isinstance(content, dict):
        return content

    raw_text = resolve_text_content(content, file_path)
    if not raw_text.strip():
        return None

    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError as err:
        raise ValueError(f"Invalid {manifest_name} JSON syntax: {err}") from err

    if not isinstance(parsed, dict):
        raise TypeError(f"Invalid {manifest_name}: top-level JSON value must be an object.")
    return parsed


def normalize_npm_spec(raw_name: str, raw_spec: str) -> tuple[str, str, str | None, str | None]:
    """Normalize an npm dependency name and version spec into (name, constraint, pinned_version, warning)."""
    spec = raw_spec.strip()
    if spec.startswith(_NON_EXACT_PREFIXES):
        return raw_name, spec, None, f"Skipped local or catalog reference: {raw_name}@{spec}"

    resolved_name = raw_name
    clean_spec = spec

    # Unwrap npm package aliases such as "my-alias": "npm:@scope/pkg@^1.2.3"
    if clean_spec.startswith("npm:"):
        target = clean_spec[4:].strip()
        at_idx = target.rfind("@")
        if at_idx > 0:
            resolved_name = target[:at_idx]
            clean_spec = target[at_idx + 1 :].strip() or "*"
        elif target:
            resolved_name = target
            clean_spec = "*"

    if clean_spec.startswith(_URL_PREFIXES):
        return resolved_name, clean_spec, None, None

    pinned: str | None = None
    candidate = clean_spec.lstrip("=v").strip()
    if (
        candidate
        and candidate.lower() not in _NON_VERSION_TAGS
        and not any(tok in clean_spec for tok in _RANGE_TOKENS)
        and _SEMVER_PIN_RE.match(candidate)
    ):
        pinned = candidate

    return resolved_name, clean_spec, pinned, None
