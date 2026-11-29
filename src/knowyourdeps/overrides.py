"""Lockfile override and constraint file generator for pinned transitive vulnerabilities (npm & PyPI)."""

import json

import httpx

from knowyourdeps.constraints import sort_versions
from knowyourdeps.graph import canonical_pkg_key
from knowyourdeps.models import (
    DependencyOriginsInput,
    DependencyOriginsResult,
    Ecosystem,
    GenerateOverridesInput,
    OverrideResolutionsResult,
    PackageOverrideItem,
    PackageScanResult,
    ScanResult,
    UpgradePlan,
)
from knowyourdeps.origins import analyze_dependency_origins, origin_key, origins_lookup


def _best_fixed_version_from_advisories(pkg: PackageScanResult) -> str | None:
    """Pick the highest explicit fixed_version across active advisories for a fallback override bound."""
    candidates: list[str] = []
    for v in pkg.vulnerabilities:
        if v.fixed_version and (v.affects_installed_version or not candidates):
            candidates.append(v.fixed_version)
    if not candidates:
        return None
    sorted_vers = sort_versions(candidates, pkg.ecosystem, descending=True)
    return sorted_vers[0] if sorted_vers else candidates[0]


def compute_override_resolutions(
    scan_result: ScanResult,
    upgrade_plan: UpgradePlan | None = None,
    origins_res: DependencyOriginsResult | None = None,
) -> OverrideResolutionsResult:
    """Pure synchronous core generating npm overrides and Python constraints from resolved origins & plan."""
    orig_map = origins_lookup(origins_res)
    scan_map = {canonical_pkg_key(p.name, p.ecosystem): p for p in scan_result.packages}

    step_targets: dict[str, str] = {}
    step_remaining: dict[str, int] = {}
    unresolvable_keys: set[str] = set()
    if upgrade_plan:
        for step in upgrade_plan.steps:
            k = canonical_pkg_key(step.package, step.ecosystem)
            step_targets[k] = step.to_version
            step_remaining[k] = step.cves_remaining_count
        for unres in upgrade_plan.unresolvable:
            unresolvable_keys.add(canonical_pkg_key(unres.package, unres.ecosystem))

    items: list[PackageOverrideItem] = []
    npm_overrides: dict[str, str] = {}
    yarn_resolutions: dict[str, str] = {}
    pnpm_overrides: dict[str, str] = {}
    pypi_constraints: list[str] = []
    uv_constraints: list[str] = []
    ecosystems_seen: set[Ecosystem] = set()

    for key, pkg in scan_map.items():
        if pkg.status != "vulnerable":
            continue
        origin = orig_map.get(origin_key(pkg.name, pkg.ecosystem))
        is_direct = (
            origin.is_direct
            if origin is not None
            else (bool(pkg.is_direct) if pkg.is_direct is not None else True)
        )
        if is_direct:
            continue
        if (
            upgrade_plan is not None
            and key in step_targets
            and step_remaining.get(key, 0) == 0
            and key not in unresolvable_keys
        ):
            continue

        parents = (
            list(origin.direct_parents)
            if origin and origin.direct_parents
            else list(pkg.parent_packages)
        )
        target_ver = step_targets.get(key) or _best_fixed_version_from_advisories(pkg)
        ecosystems_seen.add(pkg.ecosystem)

        if pkg.ecosystem == "npm":
            if target_ver:
                bound = f">={target_ver}"
                npm_overrides[pkg.name] = bound
                yarn_resolutions[f"**/{pkg.name}"] = bound
                pnpm_overrides[pkg.name] = bound
                caveat = (
                    f"Forces nested '{pkg.name}' to '{bound}' across consumers "
                    f"({', '.join(parents[:3]) or 'upstream parent'}). Run tests after 'npm install'."
                )
            else:
                caveat = (
                    f"No automatic patched version resolved for '{pkg.name}'; upgrade parent package "
                    f"({', '.join(parents[:3]) or 'upstream parent'}) or inspect advisories manually."
                )
            items.append(
                PackageOverrideItem(
                    package=pkg.name,
                    ecosystem="npm",
                    current_version=pkg.version,
                    target_version=target_ver,
                    is_direct=False,
                    parent_packages=parents,
                    override_mechanism="npm_overrides" if target_ver else "manual_review",
                    caveat=caveat,
                )
            )
        else:
            if target_ver:
                spec = f"{pkg.name}>={target_ver}"
                pypi_constraints.append(spec)
                uv_constraints.append(spec)
                caveat = (
                    f"Constrains '{pkg.name}' to '>={target_ver}' without modifying parent declarations "
                    f"({', '.join(parents[:3]) or 'upstream parent'}). Re-run resolver and test suite."
                )
            else:
                caveat = (
                    f"No patched wheel resolved automatically for '{pkg.name}'; upgrade parent package "
                    f"({', '.join(parents[:3]) or 'upstream parent'}) or replace parent."
                )
            items.append(
                PackageOverrideItem(
                    package=pkg.name,
                    ecosystem="pypi",
                    current_version=pkg.version,
                    target_version=target_ver,
                    is_direct=False,
                    parent_packages=parents,
                    override_mechanism="pip_constraints" if target_ver else "manual_review",
                    caveat=caveat,
                )
            )

    npm_snippet = json.dumps({"overrides": npm_overrides}, indent=2) if npm_overrides else ""
    pypi_snippet = ""
    if pypi_constraints:
        constraints_lines = "\n".join(sorted(set(pypi_constraints)))
        uv_items = ", ".join(f'"{c}"' for c in sorted(set(uv_constraints)))
        pypi_snippet = (
            "# constraints.txt (run: pip install -r requirements.txt -c constraints.txt)\n"
            f"{constraints_lines}\n\n"
            "# OR inside pyproject.toml (when using uv):\n"
            "[tool.uv]\n"
            f"constraint-dependencies = [{uv_items}]"
        )

    caveats: list[str] = []
    if npm_overrides or pypi_constraints:
        caveats.append(
            "Test runtime compatibility carefully: overrides force a child dependency newer than what its "
            "parent originally tested against."
        )
    if npm_overrides:
        caveats.append(
            "In npm, prefer upgrading the direct parent package first if available; regenerate package-lock.json "
            "with `npm install` after editing `overrides`."
        )
    if pypi_constraints:
        caveats.append(
            "For Python Poetry projects, use `poetry update <package>` (Poetry refuses overrides conflicting "
            "with parent bounds unless updated upstream); for pip/uv, apply `constraints.txt` or `[tool.uv]`."
        )

    return OverrideResolutionsResult(
        ecosystem_targets=sorted(ecosystems_seen),  # type: ignore[arg-type]
        items=items,
        npm_overrides=npm_overrides,
        yarn_resolutions=yarn_resolutions,
        pnpm_overrides=pnpm_overrides,
        pypi_constraints=sorted(set(pypi_constraints)),
        uv_constraint_dependencies=sorted(set(uv_constraints)),
        npm_snippet=npm_snippet,
        pypi_snippet=pypi_snippet,
        caveats=caveats,
    )


async def generate_override_resolutions(
    input_data: GenerateOverridesInput,
    client: httpx.AsyncClient | None = None,
) -> OverrideResolutionsResult:
    """Generate npm `overrides`/`resolutions` and Python `constraints.txt`/`uv` constraints for pinned sub-packages."""
    origins_res = input_data.dependency_origins
    if origins_res is None:
        origins_res = await analyze_dependency_origins(
            DependencyOriginsInput(
                scan_result=input_data.scan_result,
                lockfile_content=input_data.lockfile_content,
                manifest_content=input_data.manifest_content,
                vulnerable_only=False,
            ),
            client=client,
        )
    return compute_override_resolutions(
        input_data.scan_result,
        upgrade_plan=input_data.upgrade_plan,
        origins_res=origins_res,
    )
