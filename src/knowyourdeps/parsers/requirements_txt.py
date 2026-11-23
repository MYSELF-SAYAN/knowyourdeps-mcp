"""Parser for Python requirements.txt files."""

from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement

from knowyourdeps.models import ParsedDependency, ParseRequirementsInput, ParseResult


def parse_requirements(input_data: ParseRequirementsInput) -> ParseResult:
    """Parse requirements.txt content or file path into typed dependencies."""
    raw_content = input_data.content
    warnings: list[str] = []

    if input_data.file_path:
        p = Path(input_data.file_path)
        if not p.exists():
            raise FileNotFoundError(f"File not found: {input_data.file_path}")
        raw_content = p.read_text(encoding="utf-8")

    if not raw_content:
        return ParseResult(dependencies=[], total_count=0, warnings=["Empty requirements.txt provided"])

    dependencies: list[ParsedDependency] = []
    lines = raw_content.splitlines()

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()

        # Skip blank lines or comments
        if not stripped or stripped.startswith("#"):
            continue

        # Strip inline comments
        if " #" in stripped:
            stripped = stripped.split(" #", 1)[0].strip()

        # Handle unsupported options/includes
        if stripped.startswith(("-r ", "--requirement ", "-c ", "--constraint ", "-f ", "--find-links ")):
            warnings.append(f"Line {idx}: Skipped nested include option '{stripped}'")
            continue
        if stripped.startswith(("-e ", "--editable ")):
            warnings.append(f"Line {idx}: Skipped editable installation '{stripped}'")
            continue
        if stripped.startswith(("git+", "http://", "https://", "svn+", "hg+")):
            warnings.append(f"Line {idx}: Skipped direct URL dependency '{stripped}'")
            continue

        try:
            req = Requirement(stripped)
            name = req.name
            spec_str = str(req.specifier) if req.specifier else ">=0"
            extras = list(req.extras)

            # Check if pinned with exact version (==x.y.z)
            pinned: str | None = None
            for spec in req.specifier:
                if spec.operator == "==":
                    pinned = spec.version
                    break

            dependencies.append(
                ParsedDependency(
                    name=name,
                    constraint=spec_str,
                    pinned_version=pinned,
                    ecosystem="pypi",
                    group="dependencies",
                    extras=extras,
                    line_number=idx,
                    is_dev=False,
                )
            )
        except InvalidRequirement as err:
            warnings.append(f"Line {idx}: Could not parse '{stripped}': {err}")

    return ParseResult(
        dependencies=dependencies,
        total_count=len(dependencies),
        warnings=warnings,
        groups={"dependencies": len(dependencies)},
    )
