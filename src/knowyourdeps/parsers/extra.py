"""Parsers for additional manifests (pyproject.toml, uv.lock, poetry.lock, yarn.lock, pnpm-lock.yaml) and auto-detection."""

import re
import tomllib
from pathlib import Path
from typing import Any

from packaging.requirements import InvalidRequirement

from knowyourdeps.models import (
    ParsedDependency,
    ParseLockFileInput,
    ParseManifestInput,
    ParsePackageJsonInput,
    ParseRequirementsInput,
    ParseResult,
)
from knowyourdeps.parsers.common import normalize_npm_spec, resolve_json_object, resolve_text_content
from knowyourdeps.parsers.package_json import parse_package_json, parse_package_json_dict
from knowyourdeps.parsers.package_lock import parse_package_lock, parse_package_lock_dict
from knowyourdeps.parsers.requirements_txt import parse_pep508_requirement, parse_requirements

_DEV_GROUP_NAMES = {"dev", "test", "tests", "testing", "lint", "typing", "docs", "ci", "dev-dependencies"}


def _parse_poetry_spec(
    name: str,
    raw_spec: Any,
    *,
    group: str,
    is_dev: bool,
) -> ParsedDependency | None:
    """Convert a Poetry dependency table entry into a ParsedDependency."""
    if name.lower() == "python":
        return None
    if isinstance(raw_spec, list) and raw_spec:
        raw_spec = raw_spec[0]
    if isinstance(raw_spec, dict):
        if raw_spec.get("path") or raw_spec.get("git") or raw_spec.get("url"):
            constraint = str(raw_spec.get("git") or raw_spec.get("url") or raw_spec.get("path"))
            return ParsedDependency(
                name=name,
                constraint=constraint,
                pinned_version=None,
                ecosystem="pypi",
                group=group,
                extras=list(raw_spec.get("extras", [])),
                is_dev=is_dev,
            )
        spec_str = str(raw_spec.get("version", "*"))
        extras = list(raw_spec.get("extras", []))
    elif isinstance(raw_spec, str):
        spec_str = raw_spec.strip()
        extras = []
    else:
        return None

    clean_pin = spec_str.lstrip("=").strip()
    pinned = (
        clean_pin
        if clean_pin
        and not any(ch in spec_str for ch in ("^", "~", ">", "<", "*", ",", " "))
        and re.match(r"^\d", clean_pin)
        else None
    )
    return ParsedDependency(
        name=name,
        constraint=spec_str,
        pinned_version=pinned,
        ecosystem="pypi",
        group=group,
        extras=extras,
        is_dev=is_dev,
    )


def parse_pyproject_toml_text(raw_content: str, *, include_dev: bool = True) -> ParseResult:
    """Parse PEP 621 / PEP 735 / Poetry pyproject.toml dependencies."""
    if not raw_content.strip():
        return ParseResult(dependencies=[], total_count=0, warnings=["Empty pyproject.toml provided"])

    try:
        data = tomllib.loads(raw_content)
    except tomllib.TOMLDecodeError as err:
        raise ValueError(f"Invalid pyproject.toml syntax: {err}") from err

    project = data.get("project") if isinstance(data.get("project"), dict) else {}
    poetry = data.get("tool", {}).get("poetry") if isinstance(data.get("tool", {}).get("poetry"), dict) else {}

    project_name = project.get("name") or poetry.get("name")
    project_version = project.get("version") or poetry.get("version")
    dependencies: list[ParsedDependency] = []
    warnings: list[str] = []
    groups: dict[str, int] = {}

    def _add_pep508_list(items: Any, group_name: str, is_dev: bool) -> None:
        if not isinstance(items, list):
            return
        count = 0
        for item in items:
            if not isinstance(item, str) or not item.strip():
                continue
            try:
                dependencies.append(parse_pep508_requirement(item.strip(), group=group_name, is_dev=is_dev))
                count += 1
            except InvalidRequirement as err:
                warnings.append(f"{group_name}: Could not parse '{item}': {err}")
        if count:
            groups[group_name] = groups.get(group_name, 0) + count

    # PEP 621 [project.dependencies] & [project.optional-dependencies]
    _add_pep508_list(project.get("dependencies"), "dependencies", False)
    opt_deps = project.get("optional-dependencies")
    if isinstance(opt_deps, dict):
        for grp, items in opt_deps.items():
            is_dev = grp.lower() in _DEV_GROUP_NAMES
            if is_dev and not include_dev:
                continue
            _add_pep508_list(items, f"optional-dependencies.{grp}", is_dev)

    # PEP 735 [dependency-groups] (used by uv/pip)
    dep_groups = data.get("dependency-groups")
    if isinstance(dep_groups, dict):
        for grp, items in dep_groups.items():
            is_dev = grp.lower() in _DEV_GROUP_NAMES
            if is_dev and not include_dev:
                continue
            _add_pep508_list(items, f"dependency-groups.{grp}", is_dev)

    # Poetry [tool.poetry.dependencies], dev-dependencies, and [tool.poetry.group.<grp>.dependencies]
    if isinstance(poetry.get("dependencies"), dict):
        count = 0
        for name, spec in poetry["dependencies"].items():
            parsed = _parse_poetry_spec(name, spec, group="dependencies", is_dev=False)
            if parsed:
                dependencies.append(parsed)
                count += 1
        if count:
            groups["dependencies"] = groups.get("dependencies", 0) + count

    if include_dev and isinstance(poetry.get("dev-dependencies"), dict):
        count = 0
        for name, spec in poetry["dev-dependencies"].items():
            parsed = _parse_poetry_spec(name, spec, group="dev-dependencies", is_dev=True)
            if parsed:
                dependencies.append(parsed)
                count += 1
        if count:
            groups["dev-dependencies"] = count

    if isinstance(poetry.get("group"), dict):
        for grp, grp_body in poetry["group"].items():
            if not isinstance(grp_body, dict) or not isinstance(grp_body.get("dependencies"), dict):
                continue
            is_dev = grp.lower() in _DEV_GROUP_NAMES
            if is_dev and not include_dev:
                continue
            count = 0
            for name, spec in grp_body["dependencies"].items():
                parsed = _parse_poetry_spec(name, spec, group=f"poetry.{grp}", is_dev=is_dev)
                if parsed:
                    dependencies.append(parsed)
                    count += 1
            if count:
                groups[f"poetry.{grp}"] = count

    return ParseResult(
        dependencies=dependencies,
        total_count=len(dependencies),
        warnings=warnings,
        project_name=project_name,
        project_version=project_version,
        groups=groups,
    )


def parse_toml_lockfile_text(raw_content: str) -> ParseResult:
    """Parse uv.lock or poetry.lock TOML lockfiles via [[package]] tables."""
    if not raw_content.strip():
        return ParseResult(dependencies=[], total_count=0, warnings=["Empty lockfile provided"])

    try:
        data = tomllib.loads(raw_content)
    except tomllib.TOMLDecodeError as err:
        raise ValueError(f"Invalid TOML lockfile syntax: {err}") from err

    packages = data.get("package", [])
    dependencies: list[ParsedDependency] = []
    seen: set[tuple[str, str]] = set()

    if isinstance(packages, list):
        for pkg in packages:
            if not isinstance(pkg, dict):
                continue
            name = pkg.get("name")
            version = pkg.get("version")
            if not isinstance(name, str) or not isinstance(version, str) or not version:
                continue
            key = (name, version)
            if key in seen:
                continue
            seen.add(key)
            category = str(pkg.get("category", "main")).lower()
            is_dev = category == "dev"
            dependencies.append(
                ParsedDependency(
                    name=name,
                    constraint=f"=={version}",
                    pinned_version=version,
                    ecosystem="pypi",
                    group="devDependencies" if is_dev else "dependencies",
                    is_dev=is_dev,
                )
            )

    return ParseResult(
        dependencies=dependencies,
        total_count=len(dependencies),
        groups={"dependencies": len(dependencies)},
    )


def _extract_yarn_header_name(header_line: str) -> tuple[str, str] | None:
    """Extract (package_name, constraint) from the first selector of a yarn.lock entry header."""
    first_selector = header_line.rstrip(":").split(",", 1)[0].strip().strip("'\"")
    if not first_selector or first_selector == "__metadata":
        return None
    # Split at the package/version separator while preserving leading @scope/ prefixes
    search_start = 1 if first_selector.startswith("@") else 0
    at_idx = first_selector.find("@", search_start)
    if at_idx <= 0:
        return None
    name = first_selector[:at_idx]
    constraint = first_selector[at_idx + 1 :].removeprefix("npm:")
    return name, constraint


def parse_yarn_lock_text(raw_content: str) -> ParseResult:
    """Parse Yarn v1 and Yarn Berry yarn.lock files."""
    if not raw_content.strip():
        return ParseResult(dependencies=[], total_count=0, warnings=["Empty yarn.lock provided"])

    dependencies: list[ParsedDependency] = []
    seen: set[tuple[str, str]] = set()
    current_header: tuple[str, str] | None = None

    for raw_line in raw_content.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            if not raw_line.strip():
                current_header = None
            continue

        if not raw_line.startswith((" ", "\t")) and raw_line.rstrip().endswith(":"):
            current_header = _extract_yarn_header_name(raw_line.strip())
            continue

        if current_header:
            stripped = raw_line.strip()
            match = re.match(r'^version[:\s]+["\']?([^"\'\s]+)["\']?$', stripped)
            if match:
                pkg_name, constraint = current_header
                version = match.group(1)
                key = (pkg_name, version)
                if key not in seen:
                    seen.add(key)
                    dependencies.append(
                        ParsedDependency(
                            name=pkg_name,
                            constraint=constraint or version,
                            pinned_version=version,
                            ecosystem="npm",
                            group="dependencies",
                            is_dev=False,
                        )
                    )
                current_header = None

    return ParseResult(
        dependencies=dependencies,
        total_count=len(dependencies),
        groups={"dependencies": len(dependencies)},
    )


def _parse_pnpm_package_key(raw_line: str) -> tuple[str, str] | None:
    """Extract (package_name, version) from a pnpm-lock.yaml packages entry key."""
    key_part = raw_line.strip()
    if not key_part.endswith(":"):
        return None
    key_part = key_part[:-1].strip().strip("'\"").lstrip("/")
    # Remove parenthesized peer dependency suffixes while keeping underscores in package names intact
    base_spec = key_part.split("(", 1)[0]
    search_start = 1 if base_spec.startswith("@") else 0
    at_idx = base_spec.find("@", search_start)
    if at_idx <= 0:
        return None
    pkg_name = base_spec[:at_idx]
    # Strip pnpm v6+ underscore peer suffixes after the version delimiter (e.g. 1.2.3_react@18.2.0)
    version_part = base_spec[at_idx + 1 :].split("_", 1)[0]
    if not version_part:
        return None
    return pkg_name, version_part


def parse_pnpm_lock_text(raw_content: str) -> ParseResult:
    """Parse pnpm-lock.yaml (v5, v6, and v9) resolved packages without external YAML dependencies."""
    if not raw_content.strip():
        return ParseResult(dependencies=[], total_count=0, warnings=["Empty pnpm-lock.yaml provided"])

    dependencies: list[ParsedDependency] = []
    seen: set[tuple[str, str]] = set()
    in_packages = False

    for raw_line in raw_content.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        if not raw_line.startswith((" ", "\t")):
            in_packages = stripped == "packages:"
            continue

        if not in_packages:
            continue

        indent = len(raw_line) - len(raw_line.lstrip(" \t"))
        if indent <= 4 and stripped.endswith(":"):
            parsed_key = _parse_pnpm_package_key(raw_line)
            if parsed_key:
                pkg_name, raw_ver = parsed_key
                _, _, pinned, _ = normalize_npm_spec(pkg_name, raw_ver)
                version = pinned or raw_ver
                key = (pkg_name, version)
                if key not in seen:
                    seen.add(key)
                    dependencies.append(
                        ParsedDependency(
                            name=pkg_name,
                            constraint=version,
                            pinned_version=version,
                            ecosystem="npm",
                            group="dependencies",
                            is_dev=False,
                        )
                    )

    return ParseResult(
        dependencies=dependencies,
        total_count=len(dependencies),
        groups={"dependencies": len(dependencies)},
    )


def parse_manifest(input_data: ParseManifestInput) -> ParseResult:
    """Auto-detect manifest or lockfile format and parse all dependencies uniformly."""
    if isinstance(input_data.content, dict):
        data = input_data.content
        if "lockfileVersion" in data or "packages" in data:
            return parse_package_lock_dict(data, max_depth=input_data.max_depth)
        deps_val = data.get("dependencies")
        if isinstance(deps_val, dict) and any(isinstance(v, dict) for v in deps_val.values()):
            return parse_package_lock_dict(data, max_depth=input_data.max_depth)
        return parse_package_json_dict(data, include_dev=input_data.include_dev)

    hint_name = ""
    if input_data.filename:
        hint_name = Path(input_data.filename).name.lower()
    elif input_data.file_path:
        hint_name = Path(input_data.file_path).name.lower()

    if hint_name in ("package-lock.json", "npm-shrinkwrap.json"):
        return parse_package_lock(
            ParseLockFileInput(
                content=input_data.content if not isinstance(input_data.content, list) else None,
                file_path=input_data.file_path,
                max_depth=input_data.max_depth,
            )
        )
    if hint_name == "package.json":
        return parse_package_json(
            ParsePackageJsonInput(
                content=input_data.content if not isinstance(input_data.content, list) else None,
                file_path=input_data.file_path,
                include_dev=input_data.include_dev,
            )
        )

    raw_text = resolve_text_content(input_data.content, input_data.file_path)
    if not raw_text.strip():
        return ParseResult(dependencies=[], total_count=0, warnings=["Empty manifest provided"])

    if hint_name == "pyproject.toml":
        return parse_pyproject_toml_text(raw_text, include_dev=input_data.include_dev)
    if hint_name in ("uv.lock", "poetry.lock"):
        return parse_toml_lockfile_text(raw_text)
    if hint_name == "yarn.lock":
        return parse_yarn_lock_text(raw_text)
    if hint_name == "pnpm-lock.yaml":
        return parse_pnpm_lock_text(raw_text)
    if hint_name.endswith(".txt"):
        return parse_requirements(ParseRequirementsInput(content=raw_text))

    # Content-based auto-detection when filename isn't specified
    stripped = raw_text.lstrip()
    if stripped.startswith("{"):
        data = resolve_json_object(raw_text, None, "manifest") or {}
        if "lockfileVersion" in data or "packages" in data:
            return parse_package_lock_dict(data, max_depth=input_data.max_depth)
        deps_val = data.get("dependencies")
        if isinstance(deps_val, dict) and any(isinstance(v, dict) for v in deps_val.values()):
            return parse_package_lock_dict(data, max_depth=input_data.max_depth)
        return parse_package_json_dict(data, include_dev=input_data.include_dev)

    if "lockfileVersion:" in raw_text and ("packages:" in raw_text or "importers:" in raw_text):
        return parse_pnpm_lock_text(raw_text)

    if "yarn lockfile" in raw_text.lower() or re.search(
        r'^["\']?@?[^:\n]+@[^:\n]+["\']?:\s*\n\s+version[:\s]', raw_text, re.MULTILINE
    ):
        return parse_yarn_lock_text(raw_text)

    if "[[package]]" in raw_text and "[project]" not in raw_text and "[tool.poetry]" not in raw_text:
        return parse_toml_lockfile_text(raw_text)

    if any(marker in raw_text for marker in ("[project]", "[tool.poetry]", "[dependency-groups]")):
        return parse_pyproject_toml_text(raw_text, include_dev=input_data.include_dev)

    return parse_requirements(ParseRequirementsInput(content=raw_text))
