"""Safe version discovery: intersects consumer constraints and filters out CVE-affected releases."""

from typing import Literal

import httpx

from knowyourdeps.constraints import (
    is_prerelease_version,
    major_version,
    satisfies_constraint,
    sort_versions,
)
from knowyourdeps.graph import ROOT_NODE, DependencyGraph
from knowyourdeps.models import Ecosystem, SafeVersionResult, VulnerabilityRecord
from knowyourdeps.providers.npm import get_npm_versions
from knowyourdeps.providers.osv import batch_check_versions_for_cves
from knowyourdeps.providers.pypi import get_pypi_versions
from knowyourdeps.semver_utils import compare_ecosystem_versions, is_semver_in_range

_EXACT_RANGE_TOKENS = ("^", "~", ">", "<", "*", "x", "X", "|", " ", ",")


def _is_exact_pin_constraint(constraint: str) -> bool:
    c = (constraint or "").strip()
    if not c:
        return False
    if c.startswith(("==", "===")):
        return not any(tok in c[2:] for tok in ("*", "<", ">", ","))
    return not any(tok in c for tok in _EXACT_RANGE_TOKENS)


def _format_upgrade_command(package_name: str, target_version: str | None, ecosystem: Ecosystem) -> str:
    if not target_version:
        return ""
    if ecosystem == "npm":
        return f"npm install {package_name}@{target_version}"
    return f"pip install --upgrade {package_name}=={target_version}"


def advisory_affects_version(vuln: VulnerabilityRecord, version: str, ecosystem: Ecosystem) -> bool:
    """Evaluate whether a known advisory still affects candidate `version` (npm SemVer & PyPI PEP 440)."""
    if not version or version == "latest":
        return False

    rng = (vuln.affected_range or "").strip()
    if rng and rng.lower() not in ("all prior versions", "unknown", "*"):
        # For PyPI, normalize comma-separated OR ranges carefully; is_semver_in_range splits on '|' and '&' clauses
        if ecosystem == "pypi":
            clauses = [c.strip() for c in rng.split("|") if c.strip()]
            for clause in clauses:
                try:
                    if satisfies_constraint(version, clause, "pypi", include_prerelease=True):
                        return True
                except Exception:
                    if is_semver_in_range(version, clause):
                        return True
        else:
            if is_semver_in_range(version, rng):
                return True

        # Guard against imprecise advisory strings when fixed_version is explicitly higher on same branch
        return bool(
            vuln.fixed_version
            and vuln.affects_installed_version
            and major_version(version, ecosystem) == major_version(vuln.fixed_version, ecosystem)
            and compare_ecosystem_versions(version, vuln.fixed_version, ecosystem) < 0
            and "|" not in rng
            and not rng.startswith((">", "="))
        )

    if vuln.fixed_version:
        return compare_ecosystem_versions(version, vuln.fixed_version, ecosystem) < 0

    return False


async def get_available_versions(
    client: httpx.AsyncClient,
    package_name: str,
    ecosystem: Ecosystem,
) -> list[str]:
    """Fetch available non-deprecated / non-yanked versions from ecosystem registries."""
    if ecosystem == "npm":
        return await get_npm_versions(client, package_name)
    return await get_pypi_versions(client, package_name)


async def find_best_safe_version(
    client: httpx.AsyncClient,
    package_name: str,
    current_version: str,
    ecosystem: Ecosystem,
    graph: DependencyGraph | None = None,
    *,
    prefer: Literal["highest", "lowest"] = "highest",
    extra_constraints: list[tuple[str, str]] | None = None,
    allow_major_upgrade: bool = True,
    respect_root_range: bool = True,
    max_candidates: int = 450,
    known_advisories: list[VulnerabilityRecord] | None = None,
) -> SafeVersionResult:
    """Resolve the safest CVE-free upgrade version satisfying all consumer constraints.

    - Prefers staying within non-exact project manifest (root) ranges and same major version first,
      crossing major versions only when needed (unless `respect_root_range=False` for aggressive upgrades).
    - Respects every third-party consumer constraint in `graph` as hard constraints.
    - Cross-checks any known multi-source advisories (NVD/GHSA/OSV) so candidate targets never lag behind
      advisory fixed bounds (e.g. GHSA requiring 1.21.0 even if OSV missed 1.20.0).
    """
    notes: list[str] = []
    all_raw = await get_available_versions(client, package_name, ecosystem)
    if not all_raw:
        return SafeVersionResult(
            package=package_name,
            current_version=current_version,
            ecosystem=ecosystem,
            best_safe_version=None,
            is_cve_free=False,
            satisfies_all_consumers=False,
            notes=[f"No versions found for '{package_name}' in public {ecosystem} registry."],
        )

    current_is_pre = bool(
        current_version and current_version != "latest" and is_prerelease_version(current_version, ecosystem)
    )
    sorted_all = sort_versions(all_raw, ecosystem, descending=True)

    # Filter out prereleases unless installed version is itself a prerelease (or only prereleases exist)
    stable_or_allowed = [v for v in sorted_all if current_is_pre or not is_prerelease_version(v, ecosystem)]
    if not stable_or_allowed:
        stable_or_allowed = sorted_all

    # Candidate upgrade pool (> current_version when known)
    if current_version and current_version != "latest":
        upgrade_pool = [v for v in stable_or_allowed if compare_ecosystem_versions(v, current_version, ecosystem) > 0]
    else:
        upgrade_pool = list(stable_or_allowed)

    # Ensure current version is also batch-checked for CVE telemetry
    check_targets = list(upgrade_pool[:max_candidates])
    if current_version and current_version != "latest" and current_version not in check_targets:
        check_targets.append(current_version)

    cve_map = await batch_check_versions_for_cves(client, package_name, check_targets, ecosystem)
    active_advisories = [a for a in (known_advisories or []) if a.affects_installed_version or a.fixed_version]
    filtered_by_advisory: set[str] = set()
    all_cve_free: list[str] = []
    for v in upgrade_pool[:max_candidates]:
        if v in cve_map:
            continue
        if active_advisories and any(advisory_affects_version(adv, v, ecosystem) for adv in active_advisories):
            filtered_by_advisory.add(v)
            continue
        all_cve_free.append(v)

    current_is_clean = bool(
        current_version
        and current_version != "latest"
        and current_version not in cve_map
        and not any(advisory_affects_version(adv, current_version, ecosystem) for adv in active_advisories)
    )
    if filtered_by_advisory:
        notes.append(
            f"Excluded {len(filtered_by_advisory)} candidate(s) still affected by scan advisories "
            f"(e.g. {', '.join(sorted(filtered_by_advisory)[:3])})."
        )

    if current_is_clean and not extra_constraints:
        notes.append(f"Installed version {current_version} has 0 OSV vulnerabilities.")

    # Separate hard third-party constraints from project root manifest constraints
    hard_constraints: list[tuple[str, str]] = list(extra_constraints or [])
    root_range_constraints: list[str] = []

    if graph is not None:
        for edge in graph.consumers_of(package_name, ecosystem, include_root=True):
            if edge.consumer == ROOT_NODE:
                if not _is_exact_pin_constraint(edge.constraint):
                    root_range_constraints.append(edge.constraint)
            else:
                cons_node = graph.get_node(edge.consumer, ecosystem)
                cons_label = f"{edge.consumer}@{cons_node.installed_version}" if cons_node else edge.consumer
                hard_constraints.append((cons_label, edge.constraint))

    # Track which hard constraints block which CVE-free releases
    constraint_violations: list[str] = []
    for cons_label, cons_spec in hard_constraints:
        blocked = [v for v in all_cve_free if not satisfies_constraint(v, cons_spec, ecosystem)]
        if blocked:
            sample = ", ".join(blocked[:4])
            suffix = f" (+{len(blocked) - 4} more)" if len(blocked) > 4 else ""
            constraint_violations.append(f"{cons_label} requires {package_name} {cons_spec} (blocks {sample}{suffix})")

    sibling_compatible_safe = [
        v for v in all_cve_free if all(satisfies_constraint(v, c, ecosystem) for _, c in hard_constraints)
    ]

    satisfies_consumers = bool(sibling_compatible_safe)
    chosen: str | None = None
    breaking_changes = False

    if sibling_compatible_safe:
        # Tier 1: Matches root manifest range (when non-exact) if respect_root_range=True
        tier_candidates = sibling_compatible_safe
        curr_major = major_version(current_version, ecosystem) if current_version else None

        if respect_root_range and root_range_constraints:
            root_matching = [
                v
                for v in sibling_compatible_safe
                if all(satisfies_constraint(v, rc, ecosystem) for rc in root_range_constraints)
            ]
            if root_matching:
                tier_candidates = root_matching
            elif not allow_major_upgrade:
                tier_candidates = []
            else:
                notes.append(
                    f"No CVE-free version satisfies root manifest range {', '.join(root_range_constraints)}; major bump required."
                )
        elif respect_root_range and curr_major is not None:
            same_major = [v for v in sibling_compatible_safe if major_version(v, ecosystem) == curr_major]
            if same_major:
                tier_candidates = same_major
            elif not allow_major_upgrade:
                tier_candidates = []

        if tier_candidates:
            chosen = tier_candidates[-1] if prefer == "lowest" else tier_candidates[0]
            if curr_major is not None and major_version(chosen, ecosystem) != curr_major:
                breaking_changes = True
                notes.append(
                    f"Upgrading from {current_version} to {chosen} crosses a major version boundary; review changelog."
                )

    if not all_cve_free:
        notes.append(f"No published version newer than {current_version} is completely free of OSV advisories.")
    elif not sibling_compatible_safe:
        notes.append(
            f"All CVE-free versions ({all_cve_free[0]} .. {all_cve_free[-1]}) conflict with existing consumer constraints."
        )

    return SafeVersionResult(
        package=package_name,
        current_version=current_version,
        ecosystem=ecosystem,
        best_safe_version=chosen,
        is_cve_free=chosen is not None,
        satisfies_all_consumers=satisfies_consumers and chosen is not None,
        breaking_changes=breaking_changes,
        all_cve_free_versions=all_cve_free[:25],
        constraint_violations=constraint_violations,
        upgrade_command=_format_upgrade_command(package_name, chosen, ecosystem),
        notes=notes,
    )
