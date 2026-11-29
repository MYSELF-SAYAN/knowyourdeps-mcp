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
from knowyourdeps.graph import ROOT_NODE
from knowyourdeps.models import (
    AlternativePackage,
    DependencyOriginsResult,
    Ecosystem,
    MermaidDiagramOutput,
    PackageOriginInfo,
    PackageScanResult,
    PackageTarget,
    ScanResult,
    SimulationResult,
    UnresolvablePackage,
    UpgradePlan,
    UpgradeStep,
    VulnerabilityRecord,
)
from knowyourdeps.resolver import advisory_affects_version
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
    blocking_reason_summary: str = ""
    cves_total: int = 0
    cves_fixed_count: int = 0
    advisories_remaining: list[str] = field(default_factory=list)
    consumers_checked: list[str] = field(default_factory=list)
    simulation: SimulationResult | None = None
    alternatives: list[AlternativePackage] = field(default_factory=list)
    partial_patch_versions: list[str] = field(default_factory=list)
    is_direct: bool = True
    parent_packages: list[str] = field(default_factory=list)
    dependency_chains: list[str] = field(default_factory=list)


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


def _summarize_short_blocker(pkg_name: str, reason: str, parents: list[str]) -> str:
    """Distill verbose solver failure reasons into 1 crisp plain-English clause (<120 chars)."""
    text = (reason or "").strip()
    while "Cascade failure on " in text:
        idx = text.find(": ")
        if idx >= 0:
            text = text[idx + 2 :].strip()
        else:
            break
    if not text:
        if parents:
            return f"Pinned by {', '.join(parents[:2])}; upgrade parent or use override."
        return f"No compatible non-breaking patch found for {pkg_name}."
    first = text.split(";", 1)[0].split(" (blocks ", 1)[0].strip()
    return (first[:115].rstrip() + "...") if len(first) > 118 else first


def normalize_mermaid_block(diagram: MermaidDiagramOutput | str | None) -> str:
    """Normalize a MermaidDiagramOutput or raw/fenced string into a clean fenced Markdown block."""
    if diagram is None:
        return ""
    if isinstance(diagram, MermaidDiagramOutput):
        return diagram.mermaid_block
    raw = str(diagram).strip()
    if not raw:
        return ""
    if raw.startswith("```mermaid"):
        return raw
    return f"```mermaid\n{raw}\n```"


async def infer_origins_offline_async(
    scan_result: ScanResult,
    *,
    lockfile_content=None,
    manifest_content=None,
) -> DependencyOriginsResult | None:
    """Offline origin fallback used when a report input includes lockfile/manifest but omitted pre-computed origins."""
    from knowyourdeps.models import DependencyOriginsInput
    from knowyourdeps.origins import analyze_dependency_origins

    if lockfile_content is None and manifest_content is None:
        return None
    return await analyze_dependency_origins(
        DependencyOriginsInput(
            scan_result=scan_result,
            lockfile_content=lockfile_content,
            manifest_content=manifest_content,
            vulnerable_only=False,
        ),
        client=None,
    )


def infer_origins_offline(
    scan_result: ScanResult,
    *,
    lockfile_content=None,
    manifest_content=None,
    dependency_origins: DependencyOriginsResult | None = None,
) -> DependencyOriginsResult | None:
    """Synchronously reconstruct direct vs transitive origins from lockfile/manifest when `dependency_origins` is omitted."""
    if dependency_origins is not None:
        return dependency_origins
    if lockfile_content is None and manifest_content is None:
        return None
    import asyncio

    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(
            infer_origins_offline_async(
                scan_result,
                lockfile_content=lockfile_content,
                manifest_content=manifest_content,
            )
        )
    # Fallback synchronous graph construction inside an active event loop (no network calls)
    import json

    from knowyourdeps.graph import DependencyGraph, _ingest_package_lock_edges, _ingest_toml_lockfile_edges
    from knowyourdeps.models import DependencyOriginsResult, PackageOriginInfo, ParseManifestInput
    from knowyourdeps.parsers.common import resolve_json_object, resolve_text_content
    from knowyourdeps.parsers.extra import parse_manifest

    targets = [PackageTarget(name=p.name, version=p.version, ecosystem=p.ecosystem, group=p.group) for p in scan_result.packages]

    graph = DependencyGraph()
    for t in targets:
        graph.add_node(t.name, t.version, t.ecosystem, group=t.group)
    if lockfile_content is not None:
        if isinstance(lockfile_content, dict):
            parsed = parse_manifest(ParseManifestInput(content=lockfile_content))
            for d in parsed.dependencies:
                if d.pinned_version:
                    graph.add_node(d.name, d.pinned_version, d.ecosystem, group=d.group, extras=d.extras)
            _ingest_package_lock_edges(graph, lockfile_content)
        else:
            raw_text = resolve_text_content(lockfile_content, None)
            if raw_text.lstrip().startswith("{"):
                lock_obj = resolve_json_object(raw_text, None, "lockfile") or json.loads(raw_text)
                parsed = parse_manifest(ParseManifestInput(content=lock_obj))
                for d in parsed.dependencies:
                    if d.pinned_version:
                        graph.add_node(d.name, d.pinned_version, d.ecosystem, group=d.group, extras=d.extras)
                _ingest_package_lock_edges(graph, lock_obj)
            elif raw_text.strip():
                parsed = parse_manifest(ParseManifestInput(content=raw_text))
                for d in parsed.dependencies:
                    if d.pinned_version:
                        graph.add_node(d.name, d.pinned_version, d.ecosystem, group=d.group, extras=d.extras)
                if "[[package]]" in raw_text:
                    _ingest_toml_lockfile_edges(graph, raw_text)
    if manifest_content is not None:
        parsed_manifest = parse_manifest(ParseManifestInput(content=manifest_content))
        for d in parsed_manifest.dependencies:
            graph.add_edge(ROOT_NODE, d.name, d.constraint, d.group, d.ecosystem)

    origins: list[PackageOriginInfo] = []
    d_cnt = 0
    t_cnt = 0
    for p in scan_result.packages:
        is_dir, parents, chains = graph.parent_chains_of(p.name, p.ecosystem)
        is_dev = "dev" in (p.group or "").lower()
        grp = ("dev" if is_dev else "direct") if is_dir else ("transitive-dev" if is_dev else "transitive-dependency")
        d_cnt += 1 if is_dir else 0
        t_cnt += 0 if is_dir else 1
        origins.append(
            PackageOriginInfo(
                package=p.name,
                version=p.version,
                ecosystem=p.ecosystem,
                is_direct=is_dir,
                is_dev=is_dev,
                dependency_group=grp,  # type: ignore[arg-type]
                direct_parents=parents,
                dependency_chains=chains,
                resolved_via_parent=(not is_dir) and bool(parents),
            )
        )
    return DependencyOriginsResult(
        total_analyzed=len(origins),
        direct_count=d_cnt,
        transitive_count=t_cnt,
        origins=origins,
    )


def resolve_package_remediation(
    pkg: PackageScanResult,
    *,
    upgrade_plan: UpgradePlan | None = None,
    simulations: dict[str, SimulationResult] | None = None,
    alternatives: dict[str, list[AlternativePackage]] | None = None,
    origin: PackageOriginInfo | None = None,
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

    # Resolve direct vs transitive origin across origin tool output, solver step, and package scan record
    if origin is not None:
        is_dir = origin.is_direct
        parents = list(origin.direct_parents)
        chains = list(origin.dependency_chains)
    elif step is not None and step.is_direct is not None:
        is_dir = step.is_direct
        parents = list(step.parent_packages)
        chains = [f"{pr} -> {pkg.name}@{pkg.version}" for pr in parents[:3]]
    elif unres is not None and unres.is_direct is not None:
        is_dir = unres.is_direct
        parents = list(unres.parent_packages)
        chains = [f"{pr} -> {pkg.name}@{pkg.version}" for pr in parents[:3]]
    elif pkg.is_direct is not None:
        is_dir = pkg.is_direct
        parents = list(pkg.parent_packages)
        chains = [f"{pr} -> {pkg.name}@{pkg.version}" for pr in parents[:3]]
    else:
        is_dir = True
        parents = []
        chains = []

    sim = (step.simulation if step else None) or _lookup_by_pkg(simulations, pkg.name, pkg.ecosystem)
    raw_alts = (
        (step.alternatives if step and step.alternatives else None)
        or (unres.alternatives if unres and unres.alternatives else None)
        or _lookup_by_pkg(alternatives, pkg.name, pkg.ecosystem)
        or []
    )
    # Never show package replacement (npm uninstall) suggestions for transitive internal sub-packages
    alts = list(raw_alts) if is_dir else []

    if step is not None:
        still_affected = [
            (a.cve_id or a.id)
            for a in active_cves
            if advisory_affects_version(a, step.to_version, pkg.ecosystem)
        ]
        fixed_count = (
            max(0, total_cves - len(still_affected))
            if still_affected
            else (max(len(step.cves_fixed), total_cves) if step.cves_remaining_count == 0 else len(step.cves_fixed))
        )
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
            cves_fixed_count=fixed_count,
            advisories_remaining=still_affected,
            consumers_checked=list(step.consumers_checked),
            simulation=sim,
            alternatives=alts,
            partial_patch_versions=all_fixed,
            is_direct=is_dir,
            parent_packages=parents,
            dependency_chains=chains,
        )

    if unres is not None:
        summary_msg = unres.blocking_reason_summary or _summarize_short_blocker(pkg.name, unres.reason, parents)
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
            blocking_reason_summary=summary_msg,
            cves_total=total_cves,
            cves_fixed_count=0,
            consumers_checked=[],
            simulation=sim,
            alternatives=alts,
            partial_patch_versions=all_fixed,
            is_direct=is_dir,
            parent_packages=parents,
            dependency_chains=chains,
        )

    if best_fixed is not None:
        remaining_best = [
            (a.cve_id or a.id)
            for a in active_cves
            if not a.fixed_version or advisory_affects_version(a, best_fixed, pkg.ecosystem)
        ]
        fixed_cnt = max(0, total_cves - len(remaining_best))
        return UnifiedRemediation(
            kind="highest_patched",
            package=pkg.name,
            ecosystem=pkg.ecosystem,
            current_version=pkg.version,
            target_version=best_fixed,
            upgrade_command=format_install_cmd(pkg.name, best_fixed, pkg.ecosystem) if is_dir else "",
            rollback_command=format_install_cmd(pkg.name, pkg.version, pkg.ecosystem),
            risk="medium",
            breaking_changes=False,
            reason=(
                f"Updates to {best_fixed} (highest patched version across advisories; pass lockfile to `get_upgrade_plan` to simulate sibling constraints)."
                if is_dir
                else f"Transitive sub-dependency patched in {best_fixed}; upgrade {', '.join(parents[:2]) or 'parent package'} or apply an override."
            ),
            cves_total=total_cves,
            cves_fixed_count=fixed_cnt,
            advisories_remaining=remaining_best,
            consumers_checked=[],
            simulation=sim,
            alternatives=alts,
            partial_patch_versions=all_fixed,
            is_direct=is_dir,
            parent_packages=parents,
            dependency_chains=chains,
        )

    return UnifiedRemediation(
        kind="manual",
        package=pkg.name,
        ecosystem=pkg.ecosystem,
        current_version=pkg.version,
        target_version=None,
        upgrade_command=format_install_cmd(pkg.name, None, pkg.ecosystem) if is_dir else "",
        rollback_command=format_install_cmd(pkg.name, pkg.version, pkg.ecosystem),
        risk="high",
        breaking_changes=True,
        reason="No fixed release published yet; review vendor advisories or migrate to an alternative.",
        blocking_reason_summary="No upstream fix published yet; review alternative or vendor mitigation.",
        cves_total=total_cves,
        cves_fixed_count=0,
        consumers_checked=[],
        simulation=sim,
        alternatives=alts,
        partial_patch_versions=[],
        is_direct=is_dir,
        parent_packages=parents,
        dependency_chains=chains,
    )


def build_simulation_verdict_text(rem: UnifiedRemediation, *, short: bool = False) -> str:
    """Produce a plain-English blast-radius summary suitable for junior developers."""
    if rem.kind == "unresolvable":
        msg = rem.blocking_reason_summary or _summarize_short_blocker(rem.package, rem.reason, rem.parent_packages)
        return msg if short else f"⚠️ Blocked: {msg}"

    if rem.advisories_remaining:
        rem_note = f"⚠️ Leaves {len(rem.advisories_remaining)} advisory open"
        return rem_note if short else f"{rem_note} ({', '.join(rem.advisories_remaining[:2])}); check higher releases."

    if rem.simulation is not None:
        sim = rem.simulation
        broken_cons = len(sim.broken_consumers)
        broken_deps = len(sim.broken_dependencies)
        new_cves = len(sim.new_cves_introduced)
        new_deps = len(sim.new_transitive_deps)
        if broken_cons == 0 and broken_deps == 0 and new_cves == 0:
            if short:
                return f"✅ Safe (`0` conflicts, `{new_cves}` new CVEs)"
            cons_note = (
                f"checked {', '.join(rem.consumers_checked[:3])}"
                if rem.consumers_checked
                else "no dependent packages broken"
            )
            return f"✅ Safe: {cons_note}; {new_cves} new CVEs introduced; {new_deps} new transitive deps."
        parts: list[str] = []
        if broken_cons:
            parts.append(f"{broken_cons} consumer constraint(s)")
        if broken_deps:
            parts.append(f"{broken_deps} cascade bump(s)")
        if new_cves:
            parts.append(f"{new_cves} new CVE(s)")
        return "⚠️ " + "; ".join(parts)

    if rem.kind == "simulated_upgrade":
        if short:
            return "✅ Safe in dependency graph"
        cons_note = f" (checked {', '.join(rem.consumers_checked[:3])})" if rem.consumers_checked else ""
        return f"✅ Verified CVE-free in upgrade graph{cons_note}; 0 broken consumers."

    if rem.kind == "highest_patched":
        if not rem.is_direct:
            parents = ", ".join(rem.parent_packages[:2]) or "parent package"
            return f"Upgrade {parents} or apply override" if short else f"ℹ️ Transitive fix in `{rem.target_version}` — upgrade `{parents}` or apply override."
        return "Patched upstream (run lockfile simulation)" if short else "ℹ️ Highest patched release across advisories (pass lockfile to `get_upgrade_plan` to simulate sibling constraints)."

    return "Manual review required" if short else "⚠️ No upstream patch version available — review options below."


def write_markdown_file(content: str, output_path: str | None, default_path: str) -> tuple[str, int]:
    """Write Markdown text to disk ensuring parent directory exists."""
    target = output_path or default_path
    out_p = Path(target)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(content, encoding="utf-8")
    return str(out_p), len(content.encode("utf-8"))
