"""Parser for Python requirements.txt files."""

import re

from packaging.requirements import InvalidRequirement, Requirement

from knowyourdeps.models import ParsedDependency, ParseRequirementsInput, ParseResult
from knowyourdeps.parsers.common import resolve_text_content

_SKIP_WITH_WARNING_PREFIXES = (
    "-r",
    "--requirement",
    "-c",
    "--constraint",
    "-e",
    "--editable",
    "git+",
    "http://",
    "https://",
    "svn+",
    "hg+",
    "bzr+",
)
_SILENT_PIP_OPTION_PREFIXES = (
    "-i ",
    "--index-url",
    "--extra-index-url",
    "--trusted-host",
    "-f ",
    "--find-links",
    "--no-index",
    "--prefer-binary",
    "--require-hashes",
    "--pre",
    "--no-deps",
    "--use-pep517",
    "--no-build-isolation",
    "--only-binary",
    "--no-binary",
)
_INLINE_PIP_FLAGS_RE = re.compile(r"\s+(?:--hash|--install-option|--global-option|--config-settings)(?:=\S+|\s+\S+)")
_INLINE_COMMENT_RE = re.compile(r"\s+#.*$")


def _join_line_continuations(raw_content: str) -> list[tuple[int, str]]:
    """Join trailing backslash continuations while preserving starting 1-based line numbers."""
    logical_lines: list[tuple[int, str]] = []
    buffer: list[str] = []
    start_line = 1

    for idx, raw_line in enumerate(raw_content.splitlines(), start=1):
        if not buffer:
            start_line = idx
        stripped_end = raw_line.rstrip()
        if stripped_end.endswith("\\"):
            buffer.append(stripped_end[:-1].strip())
            continue
        buffer.append(raw_line.strip())
        logical_lines.append((start_line, " ".join(part for part in buffer if part)))
        buffer.clear()

    if buffer:
        logical_lines.append((start_line, " ".join(part for part in buffer if part)))
    return logical_lines


def parse_pep508_requirement(
    line: str,
    *,
    group: str = "dependencies",
    line_number: int | None = None,
    is_dev: bool = False,
) -> ParsedDependency:
    """Parse a single PEP 508 requirement string into a ParsedDependency."""
    req = Requirement(line)
    if req.url:
        spec_str = req.url
        pinned = None
    else:
        spec_str = str(req.specifier) if req.specifier else ">=0"
        pinned = None
        for spec in req.specifier:
            if spec.operator in ("==", "===") and "*" not in spec.version:
                pinned = spec.version
                break

    return ParsedDependency(
        name=req.name,
        constraint=spec_str,
        pinned_version=pinned,
        ecosystem="pypi",
        group=group,
        extras=list(req.extras),
        line_number=line_number,
        is_dev=is_dev,
    )


def parse_requirements(input_data: ParseRequirementsInput) -> ParseResult:
    """Parse requirements.txt content or file path into typed dependencies."""
    raw_content = resolve_text_content(input_data.content, input_data.file_path)

    if not raw_content.strip():
        return ParseResult(dependencies=[], total_count=0, warnings=["Empty requirements.txt provided"])

    dependencies: list[ParsedDependency] = []
    warnings: list[str] = []

    for idx, line in _join_line_continuations(raw_content):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        # Preserve URL fragment #egg=... checks before stripping inline whitespace comments
        if any(stripped.startswith(p) for p in _SKIP_WITH_WARNING_PREFIXES):
            if stripped.startswith(("-r", "--requirement", "-c", "--constraint")):
                warnings.append(f"Line {idx}: Skipped nested include option '{stripped}'")
            elif stripped.startswith(("-e", "--editable")):
                warnings.append(f"Line {idx}: Skipped editable installation '{stripped}'")
            else:
                warnings.append(f"Line {idx}: Skipped direct URL dependency '{stripped}'")
            continue

        stripped = _INLINE_COMMENT_RE.sub("", stripped).strip()
        if not stripped:
            continue

        if stripped.startswith(_SILENT_PIP_OPTION_PREFIXES):
            continue

        cleaned = _INLINE_PIP_FLAGS_RE.sub("", stripped).strip()
        if not cleaned:
            continue

        try:
            dependencies.append(parse_pep508_requirement(cleaned, line_number=idx))
        except InvalidRequirement as err:
            warnings.append(f"Line {idx}: Could not parse '{cleaned}': {err}")

    return ParseResult(
        dependencies=dependencies,
        total_count=len(dependencies),
        warnings=warnings,
        groups={"dependencies": len(dependencies)},
    )
