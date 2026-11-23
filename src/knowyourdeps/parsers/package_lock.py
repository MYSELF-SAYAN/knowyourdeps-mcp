"""Parser for npm package-lock.json resolved dependency lockfiles."""

import json
from pathlib import Path

from knowyourdeps.models import ParsedDependency, ParseLockFileInput, ParseResult


def parse_package_lock(input_data: ParseLockFileInput) -> ParseResult:
    """Parse package-lock.json (supporting v1, v2, and v3 schemas)."""
    raw_content = input_data.content

    if input_data.file_path:
        p = Path(input_data.file_path)
        if not p.exists():
            raise FileNotFoundError(f"File not found: {input_data.file_path}")
        raw_content = p.read_text(encoding="utf-8")

    if not raw_content:
        return ParseResult(
            dependencies=[],
            total_count=0,
            warnings=["Empty package-lock.json provided"],
        )

    try:
        data = json.loads(raw_content)
    except json.JSONDecodeError as err:
        raise ValueError(f"Invalid package-lock.json syntax: {err}")

    lockfile_version = data.get("lockfileVersion", 1)
    project_name = data.get("name")
    project_version = data.get("version")
    dependencies: list[ParsedDependency] = []
    seen_packages: set[tuple[str, str]] = set()
    warnings: list[str] = []
    direct_count = 0
    dev_count = 0

    # Modern package-lock.json (v2 and v3) store packages under data["packages"]
    packages_map = data.get("packages")
    if isinstance(packages_map, dict):
        for path_key, pkg_info in packages_map.items():
            if not path_key or not isinstance(pkg_info, dict):
                continue

            # Root entry (path_key == "") describes the parent project
            if path_key == "":
                continue

            # In v2/v3, keys are typically "node_modules/package-name"
            # or nested "node_modules/a/node_modules/b"
            parts = path_key.split("node_modules/")
            if len(parts) < 2:
                continue

            pkg_name = parts[-1]
            depth = len(parts) - 1
            if input_data.max_depth > 0 and depth > input_data.max_depth:
                continue

            version = pkg_info.get("version")
            if not version or not isinstance(version, str):
                continue

            key = (pkg_name, version)
            if key in seen_packages:
                continue
            seen_packages.add(key)

            is_dev = bool(pkg_info.get("dev", False))
            is_direct = depth == 1
            if is_direct:
                direct_count += 1
            if is_dev:
                dev_count += 1

            group = "devDependencies" if is_dev else "dependencies"

            dependencies.append(
                ParsedDependency(
                    name=pkg_name,
                    constraint=version,
                    pinned_version=version,
                    ecosystem="npm",
                    group=group,
                    is_dev=is_dev,
                )
            )

    # Legacy v1 fallback: data["dependencies"]
    elif "dependencies" in data and isinstance(data["dependencies"], dict):
        for pkg_name, pkg_info in data["dependencies"].items():
            if not isinstance(pkg_info, dict):
                continue
            version = pkg_info.get("version")
            if not version or not isinstance(version, str):
                continue

            is_dev = bool(pkg_info.get("dev", False))
            if is_dev:
                dev_count += 1
            direct_count += 1

            dependencies.append(
                ParsedDependency(
                    name=pkg_name,
                    constraint=version,
                    pinned_version=version,
                    ecosystem="npm",
                    group="devDependencies" if is_dev else "dependencies",
                    is_dev=is_dev,
                )
            )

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
