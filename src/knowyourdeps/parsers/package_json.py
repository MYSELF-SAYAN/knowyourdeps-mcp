"""Parser for npm package.json manifest files."""

from typing import Any

from knowyourdeps.models import ParsedDependency, ParsePackageJsonInput, ParseResult
from knowyourdeps.parsers.common import normalize_npm_spec, resolve_json_object


def parse_package_json_dict(data: dict[str, Any], *, include_dev: bool = True) -> ParseResult:
    """Extract normalized dependencies from a parsed package.json mapping."""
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
    if include_dev:
        target_groups.append(("devDependencies", True))

    for group_name, is_dev in target_groups:
        group_deps = data.get(group_name, {})
        if not isinstance(group_deps, dict):
            continue

        count = 0
        for name, spec in group_deps.items():
            if not isinstance(spec, str):
                continue

            resolved_name, clean_spec, pinned, warning = normalize_npm_spec(name, spec)
            if warning:
                warnings.append(f"Skipped local package reference in {group_name}: {name}@{spec}")
                continue

            dependencies.append(
                ParsedDependency(
                    name=resolved_name,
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


def parse_package_json(input_data: ParsePackageJsonInput) -> ParseResult:
    """Parse package.json content, JSON object, or file path into typed dependencies."""
    data = resolve_json_object(input_data.content, input_data.file_path, "package.json")
    if data is None:
        return ParseResult(dependencies=[], total_count=0, warnings=["Empty package.json provided"])
    return parse_package_json_dict(data, include_dev=input_data.include_dev)
