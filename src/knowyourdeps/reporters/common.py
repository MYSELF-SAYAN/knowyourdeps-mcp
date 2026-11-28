"""Shared formatting, hyperlinking, and unified remediation lookup helpers for report builders."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from knowyourdeps.endpoints import (
    github_advisory_web_url,
    npm_web_url,
    nvd_cve_detail_web_url,
    osv_web_url,
    pypi_web_url,
)
from knowyourdeps.models import (
    AlternativePackage,
    Ecosystem,
    PackageScanResult,
    SimulationResult,
    UnresolvablePackage,
    UpgradePlan,
    UpgradeStep,
    VulnerabilityRecord,
)
from knowyourdeps.semver_utils import compare_ecosystem_versions

RemediationKind = Literal["simulated_upgrade", "highest_patched", "unresolvable", "manual"]


@dataclass
class UnifiedRemediation:
    """Single resolved remediation decision for one vulnerable package."""

    kind: RemediationKind
    package: str
    ecosystem: Ecosystem
    current_version: str
    target_version: str | None
    upgrade_command: str
    rollback_command: str
    risk: Literal["none", "low", "medium", "high"]
    breaking_changes: bool = False
    reason: str = ""
    cves_total: int = 0
    cves_fixed_count: int = 0
    consumers_checked: list[str] = field(default_factory=list)
    simulation: SimulationResult | None = None
    alternatives: list[AlternativePackage] = field(default_factory=list)
    partial_patch_versions: list[str] = field(default_factory=list)


def canonical_name_key(name: str, ecosystem: Ecosystem) -> str:
    """Canonicalize package name consistently across npm and PEP 503 PyPI."""
    clean = name.strip().lower()
    return re.sub(r"[-_.]+", "-", clean) if ecosystem == "pypi" else clean


def format_package_link(name: str, ecosystem: Ecosystem) -> str:
    """Return clickable Markdown link to npmjs.com or pypi.org."""
    url = npm_web_url(name) if ecosystem == "npm" else pypi_web_url(name)
    return f"[`{name}`]({url})"


def resolve_advisory_url(
    adv_id: str,
    cve_id: str | None = None,
    ghsa_id: str | None = None,
    *,
    nvd_url: str | None = None,
    github_url: str | None = None,
    osv_url: str | None = None,
) -> str:
    """Pick the most authoritative clickable web URL for an advisory or CVE identifier."""
    upper = adv_id.upper()
    if upper.startswith("CVE-"):
        return nvd_url or nvd_cve_detail_web_url(upper)
    if upper.startswith("GHSA-"):
        return github_url or github_advisory_web_url(adv_id)
    if cve_id and nvd_url:
        return nvd_url
    if ghsa_id and github_url:
        return github_url
    return osv_url or osv_web_url(adv_id)


def hyperlink_vuln_id(
    adv_id: str,
    cve_id: str | None = None,
    ghsa_id: str | None = None,
    *,
    nvd_url: str | None = None,
    github_url: str | None = None,
    osv_url: str | None = None,
) -> str:
    """Format an advisory/CVE identifier as a clickable Markdown hyperlink."""
    url = resolve_advisory_url(
        adv_id,
        cve_id=cve_id,
        ghsa_id=ghsa_id,
        nvd_url=nvd_url,
        github_url=github_url,
        osv_url=osv_url,
    )
    return f"[`{adv_id}`]({url})"


def format_vuln_reference_links(adv: VulnerabilityRecord) -> str:
    """Build clickable verification links ([NVD], [GitHub Advisory], [OSV]) for a vulnerability record."""
    links: list[str] = []
    primary_cve = adv.cve_id or (adv.id if adv.id.upper().startswith("CVE-") else None)
    primary_ghsa = adv.ghsa_id or (adv.id if adv.id.upper().startswith("GHSA-") else None)

    nvd = adv.source_urls.nvd or (nvd_cve_detail_web_url(primary_cve) if primary_cve else None)
    github = adv.source_urls.github or (github_advisory_web_url(primary_ghsa) if primary_ghsa else None)
    osv = adv.source_urls.osv or osv_web_url(adv.id)

    if nvd:
        links.append(f"[NVD]({nvd})")
    if github:
        links.append(f"[GitHub Advisory]({github})")
    if osv:
        links.append(f"[OSV]({osv})")
    return " · ".join(links)


def format_install_cmd(name: str, version: str | None, ecosystem: Ecosystem) -> str:
    """Format an exact copy-pasteable install/upgrade command for npm or PyPI."""
    if ecosystem == "npm":
        return f"npm install {name}@{version}" if version else f"npm update {name}"
    return f"pip install --upgrade {name}=={version}" if version else f"pip install --upgrade {name}"


def format_swap_cmd(old_name: str, new_name: str, new_version: str | None, ecosystem: Ecosystem) -> str:
    """Format a safe package replacement command (uninstall vulnerable, install verified alternative)."""
    if ecosystem == "npm":
        target = f"{new_name}@{new_version}" if new_version and new_version != "latest" else new_name
        return f"npm uninstall {old_name} && npm install {target}"
    target = f"{new_name}=={new_version}" if new_version and new_version != "latest" else new_name
    return f"pip uninstall -y {old_name} && pip install {target}"


def _lookup_by_pkg[T](
    mapping: dict[str, T] | None,
    name: str,
    ecosystem: Ecosystem,
) -> T | None:
    if not mapping:
        return None
    canon = canonical_name_key(name, ecosystem)
    candidates = (
        f"{ecosystem}:{canon}",
        f"{ecosystem}:{name}",
        name,
        canon,
        name.lower(),
    )
    for k in candidates:
        if k in mapping:
            return mapping[k]
    return None


def _highest_fixed_version(
    vulns: list[VulnerabilityRecord],
    ecosystem: Ecosystem,
) -> tuple[str | None, list[str]]:
    """Compute the single highest fixed version across all CVEs for a package."""
    fixed_versions: list[str] = []
    seen: set[str] = set()
    for adv in vulns:
        fv = (adv.fixed_version or "").strip()
        if fv and fv.lower() != "unpatched" and fv not in seen:
            seen.add(fv)
            fixed_versions.append(fv)

    if not fixed_versions:
        return None, []

    best = fixed_versions[0]
    for cand in fixed_versions[1:]:
        if compare_ecosystem_versions(cand, best, ecosystem) > 0:
            best = cand
    return best, fixed_versions


def resolve_package_remediation(
    pkg: PackageScanResult,
    *,
    upgrade_plan: UpgradePlan | None = None,
    simulations: dict[str, SimulationResult] | None = None,
    alternatives: dict[str, list[AlternativePackage]] | None = None,
) -> UnifiedRemediation:
    """Resolve one unified, developer-ready remediation decision per vulnerable package."""
    canon = canonical_name_key(pkg.name, pkg.ecosystem)
    active_cves = [v for v in pkg.vulnerabilities if v.affects_installed_version] or list(pkg.vulnerabilities)
    total_cves = len(active_cves)
    best_fixed, all_fixed = _highest_fixed_version(active_cves, pkg.ecosystem)

    step: UpgradeStep | None = None
    unres: UnresolvablePackage | None = None
    if upgrade_plan is not None:
        for s in upgrade_plan.steps:
            if s.ecosystem == pkg.ecosystem and canonical_name_key(s.package, pkg.ecosystem) == canon:
                step = s
                break
        if step is None:
            for u in upgrade_plan.unresolvable:
                if u.ecosystem == pkg.ecosystem and canonical_name_key(u.package, pkg.ecosystem) == canon:
                    unres = u
                    break

    sim = (step.simulation if step else None) or _lookup_by_pkg(simulations, pkg.name, pkg.ecosystem)
    alts = (
        (step.alternatives if step and step.alternatives else None)
        or (unres.alternatives if unres and unres.alternatives else None)
        or _lookup_by_pkg(alternatives, pkg.name, pkg.ecosystem)
        or []
    )

    if step is not None:
        return UnifiedRemediation(
            kind="simulated_upgrade",
            package=pkg.name,
            ecosystem=pkg.ecosystem,
            current_version=step.from_version,
            target_version=step.to_version,
            upgrade_command=step.upgrade_command or format_install_cmd(pkg.name, step.to_version, pkg.ecosystem),
            rollback_command=step.rollback_command or format_install_cmd(pkg.name, step.from_version, pkg.ecosystem),
            risk=step.risk,
            breaking_changes=step.breaking_changes,
            reason=step.reason,
            cves_total=total_cves,
            cves_fixed_count=max(len(step.cves_fixed), total_cves) if step.cves_remaining_count == 0 else len(step.cves_fixed),
            consumers_checked=list(step.consumers_checked),
            simulation=sim,
            alternatives=list(alts),
            partial_patch_versions=all_fixed,
        )

    if unres is not None:
        return UnifiedRemediation(
            kind="unresolvable",
            package=pkg.name,
            ecosystem=pkg.ecosystem,
            current_version=pkg.version,
            target_version=best_fixed,
            upgrade_command="",
            rollback_command=format_install_cmd(pkg.name, pkg.version, pkg.ecosystem),
            risk="high",
            breaking_changes=True,
            reason=unres.reason,
            cves_total=total_cves,
            cves_fixed_count=0,
            consumers_checked=[],
            simulation=sim,
            alternatives=list(alts),
            partial_patch_versions=all_fixed,
        )

    if best_fixed is not None:
        return UnifiedRemediation(
            kind="highest_patched",
            package=pkg.name,
            ecosystem=pkg.ecosystem,
            current_version=pkg.version,
            target_version=best_fixed,
            upgrade_command=format_install_cmd(pkg.name, best_fixed, pkg.ecosystem),
            rollback_command=format_install_cmd(pkg.name, pkg.version, pkg.ecosystem),
            risk="medium",
            breaking_changes=False,
            reason=f"Updates to {best_fixed} (highest patched version covering all resolved advisories; run `get_upgrade_plan` with your lockfile for consumer-constraint simulation).",
            cves_total=total_cves,
            cves_fixed_count=sum(1 for a in active_cves if a.fixed_version),
            consumers_checked=[],
            simulation=sim,
            alternatives=list(alts),
            partial_patch_versions=all_fixed,
        )

    return UnifiedRemediation(
        kind="manual",
        package=pkg.name,
        ecosystem=pkg.ecosystem,
        current_version=pkg.version,
        target_version=None,
        upgrade_command=format_install_cmd(pkg.name, None, pkg.ecosystem),
        rollback_command=format_install_cmd(pkg.name, pkg.version, pkg.ecosystem),
        risk="high",
        breaking_changes=True,
        reason="No fixed release published in OSV/NVD for the installed advisories; consider switching to a verified alternative.",
        cves_total=total_cves,
        cves_fixed_count=0,
        consumers_checked=[],
        simulation=sim,
        alternatives=list(alts),
        partial_patch_versions=[],
    )


def build_simulation_verdict_text(rem: UnifiedRemediation) -> str:
    """Produce a plain-English blast-radius summary suitable for junior developers."""
    if rem.kind == "unresolvable":
        return f"⚠️ Blocked by dependency constraints: {rem.reason}"

    if rem.simulation is not None:
        sim = rem.simulation
        broken_cons = len(sim.broken_consumers)
        broken_deps = len(sim.broken_dependencies)
        new_cves = len(sim.new_cves_introduced)
        new_deps = len(sim.new_transitive_deps)
        if broken_cons == 0 and broken_deps == 0 and new_cves == 0:
            cons_note = (
                f"checked {', '.join(rem.consumers_checked[:3])}"
                if rem.consumers_checked
                else "no dependent packages broken"
            )
            return f"✅ Safe: {cons_note}; {new_cves} new CVEs introduced; {new_deps} new transitive deps."
        parts: list[str] = []
        if broken_cons:
            parts.append(f"{broken_cons} consumer constraint(s) affected")
        if broken_deps:
            parts.append(f"{broken_deps} downstream cascade(s)")
        if new_cves:
            parts.append(f"{new_cves} new CVE(s) introduced")
        return "⚠️ " + "; ".join(parts)

    if rem.kind == "simulated_upgrade":
        cons_note = f" (checked {', '.join(rem.consumers_checked[:3])})" if rem.consumers_checked else ""
        return f"✅ Verified CVE-free in upgrade graph{cons_note}; 0 broken consumers."

    if rem.kind == "highest_patched":
        return "ℹ️ Highest patched release across advisories (pass lockfile to `get_upgrade_plan` to simulate sibling constraints)."

    return "⚠️ No upstream patch version available — review replacement alternatives below."


def write_markdown_file(content: str, output_path: str | None, default_path: str) -> tuple[str, int]:
    """Write Markdown text to disk ensuring parent directory exists."""
    target = output_path or default_path
    out_p = Path(target)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(content, encoding="utf-8")
    return str(out_p), len(content.encode("utf-8"))
