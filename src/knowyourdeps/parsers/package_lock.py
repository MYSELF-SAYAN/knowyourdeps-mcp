"""Parser for npm package-lock.json resolved dependency lockfiles."""

from typing import Any

from knowyourdeps.models import ParsedDependency, ParseLockFileInput, ParseResult
from knowyourdeps.parsers.common import resolve_json_object


def _walk_v1_dependencies(
    deps_map: dict[str, Any],
    *,
    depth: int,
    max_depth: int,
    seen: dict[tuple[str, str], ParsedDependency],
    direct_keys: set[tuple[str, str]],
) -> None:
    """Recursively collect npm lockfileVersion 1 dependencies and nested transitive trees."""
    if max_depth > 0 and depth > max_depth:
        return

    for pkg_name, pkg_info in deps_map.items():
        if not isinstance(pkg_info, dict):
            continue
        version = pkg_info.get("version")
        if version and isinstance(version, str):
            is_dev = bool(pkg_info.get("dev", False) or pkg_info.get("devOptional", False))
            key = (pkg_name, version)
            if depth == 1:
                direct_keys.add(key)
            if key not in seen:
                seen[key] = ParsedDependency(
                    name=pkg_name,
                    constraint=version,
                    pinned_version=version,
                    ecosystem="npm",
                    group="devDependencies" if is_dev else "dependencies",
                    is_dev=is_dev,
                )

        nested = pkg_info.get("dependencies")
        if isinstance(nested, dict):
            _walk_v1_dependencies(
                nested,
                depth=depth + 1,
                max_depth=max_depth,
                seen=seen,
                direct_keys=direct_keys,
            )


def parse_package_lock_dict(data: dict[str, Any], *, max_depth: int = -1) -> ParseResult:
    """Extract resolved dependencies from a parsed package-lock.json mapping (v1, v2, and v3)."""
    lockfile_version = data.get("lockfileVersion", 1)
    project_name = data.get("name")
    project_version = data.get("version")
    warnings: list[str] = []
    seen: dict[tuple[str, str], ParsedDependency] = {}
    direct_keys: set[tuple[str, str]] = set()

    # Modern package-lock.json (v2 and v3) store resolved packages under data["packages"]
    packages_map = data.get("packages")
    if isinstance(packages_map, dict):
        for path_key, pkg_info in packages_map.items():
            if not path_key or not isinstance(pkg_info, dict):
                continue

            parts = path_key.split("node_modules/")
            if len(parts) < 2:
                continue

            depth = len(parts) - 1
            if max_depth > 0 and depth > max_depth:
                continue

            version = pkg_info.get("version")
            if not version or not isinstance(version, str):
                continue

            raw_name = pkg_info.get("name")
            pkg_name = raw_name if isinstance(raw_name, str) and raw_name.strip() else parts[-1]
            is_dev = bool(pkg_info.get("dev", False) or pkg_info.get("devOptional", False))

            key = (pkg_name, version)
            if depth == 1:
                direct_keys.add(key)
            if key not in seen:
                seen[key] = ParsedDependency(
                    name=pkg_name,
                    constraint=version,
                    pinned_version=version,
                    ecosystem="npm",
                    group="devDependencies" if is_dev else "dependencies",
                    is_dev=is_dev,
                )

    # Legacy v1 fallback: data["dependencies"] (supports arbitrary nesting)
    elif isinstance(data.get("dependencies"), dict):
        _walk_v1_dependencies(
            data["dependencies"],
            depth=1,
            max_depth=max_depth,
            seen=seen,
            direct_keys=direct_keys,
        )

    dependencies = list(seen.values())
    direct_count = len(direct_keys)
    dev_count = sum(1 for dep in dependencies if dep.is_dev)

    return ParseResult(
        dependencies=dependencies,
        total_count=len(dependencies),
        warnings=warnings,
        project_name=project_name,
        project_version=project_version,
        lockfile_version=lockfile_version,
        groups={
            "direct": direct_count,
            "transitive": len(dependencies) - direct_count,
            "dev": dev_count,
            "prod": len(dependencies) - dev_count,
        },
    )


def parse_package_lock(input_data: ParseLockFileInput) -> ParseResult:
    """Parse package-lock.json content, JSON object, or file path into typed dependencies."""
    data = resolve_json_object(input_data.content, input_data.file_path, "package-lock.json")
    if data is None:
        return ParseResult(
            dependencies=[],
            total_count=0,
            warnings=["Empty package-lock.json provided"],
        )
    return parse_package_lock_dict(data, max_depth=input_data.max_depth)
