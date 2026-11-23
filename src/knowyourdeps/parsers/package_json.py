"""Parser for npm package.json manifest files."""

import json
from pathlib import Path

from knowyourdeps.models import ParsedDependency, ParsePackageJsonInput, ParseResult


def parse_package_json(input_data: ParsePackageJsonInput) -> ParseResult:
    """Parse package.json content or file path into typed dependencies."""
    raw_content = input_data.content

    if input_data.file_path:
        p = Path(input_data.file_path)
        if not p.exists():
            raise FileNotFoundError(f"File not found: {input_data.file_path}")
        raw_content = p.read_text(encoding="utf-8")

    if not raw_content:
        return ParseResult(dependencies=[], total_count=0, warnings=["Empty package.json provided"])

    try:
        data = json.loads(raw_content)
    except json.JSONDecodeError as err:
        raise ValueError(f"Invalid package.json syntax: {err}")

    project_name = data.get("name")
    project_version = data.get("version")
    dependencies: list[ParsedDependency] = []
    warnings: list[str] = []
    groups: dict[str, int] = {}

    target_groups = [
        ("dependencies", False),
        ("peerDependencies", False),
        ("optionalDependencies", False),
    ]
    if input_data.include_dev:
        target_groups.append(("devDependencies", True))

    for group_name, is_dev in target_groups:
        group_deps = data.get(group_name, {})
        if not isinstance(group_deps, dict):
            continue

        count = 0
        for name, spec in group_deps.items():
            if not isinstance(spec, str):
                continue

            # Strip protocol prefixes if any (e.g. npm:, workspace:, file:)
            clean_spec = spec
            if clean_spec.startswith(("workspace:", "file:", "link:")):
                warnings.append(f"Skipped local package reference in {group_name}: {name}@{spec}")
                continue

            # Detect exact pinned version (no ^, ~, >, <, *)
            pinned: str | None = None
            clean_version = clean_spec.lstrip("v").strip()
            if not any(c in clean_spec for c in ("^", "~", ">", "<", "*", "x", "|", " ")):
                pinned = clean_version

            dependencies.append(
                ParsedDependency(
                    name=name,
                    constraint=clean_spec,
                    pinned_version=pinned,
                    ecosystem="npm",
                    group=group_name,
                    is_dev=is_dev,
                )
            )
            count += 1

        groups[group_name] = count

    return ParseResult(
        dependencies=dependencies,
        total_count=len(dependencies),
        warnings=warnings,
        project_name=project_name,
        project_version=project_version,
        groups=groups,
    )
