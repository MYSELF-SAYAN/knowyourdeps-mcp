"""Multi-package non-breaking upgrade planner using topological order and cascade co-solving."""

from dataclasses import dataclass, field
from typing import Literal

import httpx

from knowyourdeps.alternatives import search_alternatives_v2
from knowyourdeps.constraints import (
    classify_bump_risk,
    major_version,
    satisfies_constraint,
    sort_versions,
)
from knowyourdeps.graph import (
    ROOT_NODE,
    DependencyGraph,
    canonical_pkg_key,
    fetch_version_dependencies,
)
from knowyourdeps.models import (
    AlternativePackage,
    Ecosystem,
    PackageScanResult,
    ScanResult,
    SimulationResult,
    UnresolvablePackage,
    UpgradePlan,
    UpgradeStep,
    VulnerabilityRecord,
)
from knowyourdeps.providers.osv import batch_check_versions_for_cves
from knowyourdeps.resolver import (
    advisory_affects_version,
    find_best_safe_version,
    get_available_versions,
)
from knowyourdeps.semver_utils import compare_ecosystem_versions
from knowyourdeps.simulator import simulate_upgrade

_MAX_CASCADE_DEPTH = 5
_RISK_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3}


@dataclass
class _PlannedMutation:
    pkg_key: str
    name: str
    ecosystem: Ecosystem
    from_version: str
    to_version: str
    reason: str
    cves_fixed: list[str]
    risk: Literal["none", "low", "medium", "high"]
    breaking_changes: bool = False
    consumers_checked: list[str] = field(default_factory=list)
    simulation: SimulationResult | None = None
    alternatives: list[AlternativePackage] = field(default_factory=list)


def _upgrade_cmd(name: str, ver: str, ecosystem: Ecosystem) -> str:
    return f"npm install {name}@{ver}" if ecosystem == "npm" else f"pip install --upgrade {name}=={ver}"


def _rollback_cmd(name: str, ver: str, ecosystem: Ecosystem) -> str:
    return f"npm install {name}@{ver}" if ecosystem == "npm" else f"pip install {name}=={ver}"


def summarize_blocking_reason(
    pkg_name: str,
    raw_reason: str,
    parent_packages: list[str] | None = None,
) -> str:
    """Turn nested cascade tracebacks into a crisp 1-line junior-friendly explanation."""
    text = (raw_reason or "").strip()
    while "Cascade failure on " in text:
        idx = text.find(": ")
        if idx >= 0:
            text = text[idx + 2 :].strip()
        else:
            break

    if not text:
        if parent_packages:
            return f"Pinned by {', '.join(parent_packages[:2])}; requires parent upgrade or override."
        return f"No non-breaking patched release compatible with current {pkg_name} constraints."

    lower = text.lower()
    if "no versions found" in lower:
        return f"{pkg_name} metadata unavailable in registry."
    if "circular or deep cascade" in lower:
        if parent_packages:
            return f"Tightly coupled inside {', '.join(parent_packages[:2])}; fix parent or apply override."
        return f"Deep cyclic dependency constraints prevent isolated {pkg_name} upgrade."
    if "no published version" in lower or "completely free of osv" in lower:
        return f"No published {pkg_name} release resolves every reported advisory yet."
    if "introduces new transitive cves" in lower:
        return f"Latest {pkg_name} pulls sub-dependencies with known CVEs."

    # Keep first clean clause without "(blocks ...)" spam
    first = text.split(";", 1)[0].split(" (blocks ", 1)[0].strip()
    if len(first) > 125:
        first = first[:122].rstrip() + "..."
    return first


def _combined_command(steps: list[UpgradeStep]) -> str:
    npm_specs = [f"{s.package}@{s.to_version}" for s in steps if s.ecosystem == "npm"]
    pypi_specs = [f"{s.package}=={s.to_version}" for s in steps if s.ecosystem == "pypi"]
    cmds: list[str] = []
    if npm_specs:
        cmds.append("npm install " + " ".join(npm_specs))
    if pypi_specs:
        cmds.append("pip install --upgrade " + " ".join(pypi_specs))
    return " && ".join(cmds)


async def _find_compatible_consumer_pair(
    client: httpx.AsyncClient,
    consumer_name: str,
    consumer_current: str,
    dep_name: str,
    dep_safe_candidates: list[str],
    ecosystem: Ecosystem,
    working: DependencyGraph,
) -> tuple[str, str, list[tuple[str, str, str]]] | None:
    """Pairwise solver: find CVE-free `(consumer_ver, dep_ver)` that satisfies both sides and `consumer`'s constraints."""
    cons_versions = await get_available_versions(client, consumer_name, ecosystem)
    if not cons_versions or not dep_safe_candidates:
        return None

    newer_cons = [
        v
        for v in sort_versions(cons_versions, ecosystem, descending=False)
        if compare_ecosystem_versions(v, consumer_current, ecosystem) > 0
    ]
    if not newer_cons:
        return None

    cons_cves = await batch_check_versions_for_cves(client, consumer_name, newer_cons[:25], ecosystem)
    hard_cons_edges = working.consumers_of(consumer_name, ecosystem, include_root=False)
    dep_key = canonical_pkg_key(dep_name, ecosystem)

    for c_ver in newer_cons[:25]:
        if c_ver in cons_cves:
            continue
        if not all(satisfies_constraint(c_ver, e.constraint, ecosystem) for e in hard_cons_edges):
            continue
        c_deps = await fetch_version_dependencies(client, consumer_name, c_ver, ecosystem)
        req_constraints = [c for dn, c, _ in c_deps if canonical_pkg_key(dn, ecosystem) == dep_key]
        if not req_constraints:
            # New consumer version dropped dependency on dep_name entirely
            return c_ver, dep_safe_candidates[0], c_deps
        for d_ver in dep_safe_candidates:
            if all(satisfies_constraint(d_ver, rc, ecosystem) for rc in req_constraints):
                return c_ver, d_ver, c_deps
    return None


async def _resolve_node_with_cascades(
    client: httpx.AsyncClient,
    pkg_key: str,
    orig_versions: dict[str, str],
    vuln_cves: dict[str, list[str]],
    working: DependencyGraph,
    planned: dict[str, _PlannedMutation],
    prefer: Literal["highest", "lowest"],
    respect_root_range: bool,
    extra_constraints: list[tuple[str, str]] | None = None,
    *,
    vuln_advisories: dict[str, list[VulnerabilityRecord]] | None = None,
    reason_override: str | None = None,
    _depth: int = 0,
    _chain_visited: set[str] | None = None,
) -> tuple[bool, str]:
    """Resolve one package and recursively heal any broken downstream or upstream consumers."""
    visited = set(_chain_visited or set())
    if pkg_key in visited or _depth > _MAX_CASCADE_DEPTH:
        return False, f"Circular or deep cascade depth exceeded while resolving {pkg_key}."
    visited.add(pkg_key)

    node = working.nodes.get(pkg_key)
    if not node:
        return False, f"Package {pkg_key} missing from dependency graph."

    current_ver = node.installed_version
    orig_ver = orig_versions.get(pkg_key, current_ver)
    cves_on_pkg = vuln_cves.get(pkg_key, [])
    advs_on_pkg = (vuln_advisories or {}).get(pkg_key, [])

    safe_res = await find_best_safe_version(
        client,
        node.name,
        current_ver,
        node.ecosystem,
        working,
        prefer=prefer,
        extra_constraints=extra_constraints,
        respect_root_range=respect_root_range,
        known_advisories=advs_on_pkg,
    )

    candidate_pool: list[str] = []
    if safe_res.best_safe_version:
        candidate_pool.append(safe_res.best_safe_version)
    hard_cons = [
        (e.consumer, e.constraint) for e in working.consumers_of(node.name, node.ecosystem, include_root=False)
    ]
    if extra_constraints:
        hard_cons.extend(extra_constraints)

    ordered_cve_free = (
        list(reversed(safe_res.all_cve_free_versions)) if prefer == "lowest" else list(safe_res.all_cve_free_versions)
    )
    for alt_v in ordered_cve_free:
        if alt_v not in candidate_pool and all(satisfies_constraint(alt_v, c, node.ecosystem) for _, c in hard_cons):
            candidate_pool.append(alt_v)

    # Co-solve upstream consumers if hard consumer constraints block ALL CVE-free versions
    paired_consumer_upgrades: list[tuple[str, str, list[tuple[str, str, str]]]] = []
    if not candidate_pool and safe_res.all_cve_free_versions and hard_cons and _depth < _MAX_CASCADE_DEPTH:
        blocking_edges = [
            e
            for e in working.consumers_of(node.name, node.ecosystem, include_root=False)
            if not any(satisfies_constraint(sv, e.constraint, node.ecosystem) for sv in safe_res.all_cve_free_versions)
        ]
        if 1 <= len(blocking_edges) <= 3:
            for cand_d in ordered_cve_free[:8]:
                group_pairs: list[tuple[str, str, list[tuple[str, str, str]]]] = []
                all_paired = True
                for b_edge in blocking_edges:
                    b_node = working.get_node(b_edge.consumer, node.ecosystem)
                    b_key = canonical_pkg_key(b_edge.consumer, node.ecosystem)
                    if not b_node or b_key in visited:
                        all_paired = False
                        break
                    pair = await _find_compatible_consumer_pair(
                        client,
                        b_node.name,
                        b_node.installed_version,
                        node.name,
                        [cand_d],
                        node.ecosystem,
                        working,
                    )
                    if not pair:
                        all_paired = False
                        break
                    group_pairs.append((b_node.name, pair[0], pair[2]))
                if all_paired and group_pairs:
                    paired_consumer_upgrades.extend(group_pairs)
                    candidate_pool.append(cand_d)
                    break

    if not candidate_pool:
        if safe_res.constraint_violations:
            return False, "; ".join(safe_res.constraint_violations)
        if safe_res.notes:
            return False, "; ".join(safe_res.notes)
        return False, f"No safe non-breaking upgrade version exists for {node.name}@{current_ver}."

    last_failure = ""
    for target_ver in candidate_pool[:8]:
        sim_snapshot = working.clone()
        snapshot_mutations: list[tuple[str, str, str, list[str], str]] = []
        for cons_name, cons_ver, cons_deps in paired_consumer_upgrades:
            c_key = canonical_pkg_key(cons_name, node.ecosystem)
            c_orig = orig_versions.get(c_key, working.nodes[c_key].installed_version)
            sim_snapshot.update_node_version(cons_name, node.ecosystem, cons_ver, cons_deps)
            snapshot_mutations.append(
                (
                    c_key,
                    c_orig,
                    cons_ver,
                    list(vuln_cves.get(c_key, [])),
                    f"Co-upgraded to allow {node.name}@{target_ver}",
                )
            )

        sim = await simulate_upgrade(
            client,
            node.name,
            current_ver,
            target_ver,
            node.ecosystem,
            sim_snapshot,
            _depth=_depth,
            _visited=visited,
        )

        target_only_cves = [c for c in sim.new_cves_introduced if f"({node.name}@{target_ver})" in c]
        if target_only_cves:
            last_failure = f"{node.name}@{target_ver} introduces CVEs: {', '.join(target_only_cves)}"
            continue

        # Speculatively apply node -> target_ver on snapshot
        target_deps = await fetch_version_dependencies(client, node.name, target_ver, node.ecosystem)
        sim_snapshot.update_node_version(node.name, node.ecosystem, target_ver, target_deps)

        # Multi-pass sibling-safe cascade resolution (prevents e.g. serve-static@old falsely blocking send@new)
        pending_broken: list[tuple[str, str, str, str]] = []
        seen_pending_keys: set[str] = set()
        broken_keys = {canonical_pkg_key(b.package, node.ecosystem) for b in sim.broken_dependencies}
        topo_broken = sim_snapshot.topological_order(broken_keys)
        b_map = {canonical_pkg_key(b.package, node.ecosystem): b for b in sim.broken_dependencies}
        owner_label = f"{node.name}@{target_ver}"
        for bk in topo_broken:
            if bk in b_map and bk not in seen_pending_keys:
                b = b_map[bk]
                seen_pending_keys.add(bk)
                pending_broken.append(
                    (owner_label, b.package, b.constraint, f"Required by {owner_label} ({b.constraint})")
                )
        if paired_consumer_upgrades:
            for cons_name, cons_ver, _ in paired_consumer_upgrades:
                cons_node = sim_snapshot.get_node(cons_name, node.ecosystem)
                if not cons_node:
                    continue
                cons_label = f"{cons_name}@{cons_ver}"
                for out_edge in list(cons_node.edges_out):
                    d_node = sim_snapshot.get_node(out_edge.dependency, node.ecosystem)
                    if d_node and not satisfies_constraint(d_node.installed_version, out_edge.constraint, node.ecosystem):
                        dk = canonical_pkg_key(d_node.name, node.ecosystem)
                        if dk not in seen_pending_keys:
                            seen_pending_keys.add(dk)
                            pending_broken.append(
                                (
                                    cons_label,
                                    d_node.name,
                                    out_edge.constraint,
                                    f"Required by co-upgraded {cons_label} ({out_edge.constraint})",
                                )
                            )

        planned_backup = dict(planned)
        cascade_ok = True
        remaining = list(pending_broken)
        while remaining:
            made_progress = False
            next_remaining: list[tuple[str, str, str, str]] = []
            pass_failure = ""
            for src_label, dep_name, dep_constraint, dep_reason in remaining:
                dep_key = canonical_pkg_key(dep_name, node.ecosystem)
                dep_node = sim_snapshot.nodes.get(dep_key)
                if not dep_node:
                    cascade_ok = False
                    last_failure = f"Required dependency {dep_name} missing from graph."
                    break
                if satisfies_constraint(dep_node.installed_version, dep_constraint, node.ecosystem):
                    made_progress = True
                    continue
                ok, err_msg = await _resolve_node_with_cascades(
                    client,
                    dep_key,
                    orig_versions,
                    vuln_cves,
                    sim_snapshot,
                    planned,
                    prefer="lowest" if prefer == "lowest" else "highest",
                    respect_root_range=respect_root_range,
                    extra_constraints=[(src_label, dep_constraint)],
                    vuln_advisories=vuln_advisories,
                    reason_override=dep_reason,
                    _depth=_depth + 1,
                    _chain_visited=visited,
                )
                if ok:
                    made_progress = True
                else:
                    pass_failure = f"Cascade failure on {dep_name}: {err_msg}"
                    next_remaining.append((src_label, dep_name, dep_constraint, dep_reason))
            if not cascade_ok:
                break
            if next_remaining and not made_progress:
                cascade_ok = False
                last_failure = pass_failure
                break
            remaining = next_remaining

        if not cascade_ok:
            planned.clear()
            planned.update(planned_backup)
            continue

        # Check remaining broken consumers unless handled by cascade/pairing
        if sim.broken_consumers:
            unhandled = [
                bc
                for bc in sim.broken_consumers
                if canonical_pkg_key(bc.package, node.ecosystem)
                not in {canonical_pkg_key(cn, node.ecosystem) for cn, _, _ in paired_consumer_upgrades}
            ]
            if unhandled:
                planned.clear()
                planned.update(planned_backup)
                last_failure = "; ".join(f"{u.required_by} constrains {node.name} {u.constraint}" for u in unhandled)
                continue

        # Reject if new transitive deps introduce CVEs that remain unresolved
        if sim.new_cves_introduced:
            planned.clear()
            planned.update(planned_backup)
            last_failure = f"Introduces new transitive CVEs: {', '.join(sim.new_cves_introduced)}"
            continue

        # Commit snapshot mutations into real working graph & planned dictionary
        working.nodes = sim_snapshot.nodes
        working.root_edges = sim_snapshot.root_edges

        consumers_checked: list[str] = []
        for edge in working.consumers_of(node.name, node.ecosystem, include_root=True):
            if edge.consumer == ROOT_NODE:
                consumers_checked.append(f"project manifest ({edge.constraint})")
            else:
                cons_node = working.get_node(edge.consumer, node.ecosystem)
                ver_label = f"@{cons_node.installed_version}" if cons_node else ""
                consumers_checked.append(f"{edge.consumer}{ver_label} ({edge.constraint})")

        for c_key, c_orig, c_to, c_cves, c_reason in snapshot_mutations:
            if compare_ecosystem_versions(c_to, c_orig, node.ecosystem) != 0:
                bump_risk = classify_bump_risk(c_orig, c_to, node.ecosystem)
                major_cross = major_version(c_orig, node.ecosystem) != major_version(c_to, node.ecosystem)
                planned[c_key] = _PlannedMutation(
                    pkg_key=c_key,
                    name=working.nodes[c_key].name,
                    ecosystem=node.ecosystem,
                    from_version=c_orig,
                    to_version=c_to,
                    reason=c_reason,
                    cves_fixed=c_cves,
                    risk="medium" if major_cross or paired_consumer_upgrades else bump_risk,  # type: ignore[arg-type]
                    breaking_changes=major_cross,
                    consumers_checked=consumers_checked,
                )

        if compare_ecosystem_versions(target_ver, orig_ver, node.ecosystem) != 0:
            bump_risk = classify_bump_risk(orig_ver, target_ver, node.ecosystem)
            major_cross = major_version(orig_ver, node.ecosystem) != major_version(target_ver, node.ecosystem)
            reason = reason_override or (
                f"Fixes {', '.join(cves_on_pkg[:3])}" if cves_on_pkg else f"Safe upgrade from {orig_ver}"
            )
            step_risk = bump_risk
            if len(paired_consumer_upgrades) > 0 and _RISK_ORDER.get(step_risk, 1) < _RISK_ORDER["medium"]:
                step_risk = "medium"
            planned[pkg_key] = _PlannedMutation(
                pkg_key=pkg_key,
                name=node.name,
                ecosystem=node.ecosystem,
                from_version=orig_ver,
                to_version=target_ver,
                reason=reason,
                cves_fixed=list(cves_on_pkg),
                risk=step_risk,  # type: ignore[arg-type]
                breaking_changes=major_cross,
                consumers_checked=consumers_checked,
                simulation=sim,
            )

        return True, ""

    return False, last_failure or f"No compatible CVE-free upgrade found for {node.name}@{current_ver}."


async def generate_upgrade_plan(
    client: httpx.AsyncClient,
    scan_result: ScanResult,
    graph: DependencyGraph,
    *,
    strategy: Literal["conservative", "aggressive", "minimal"] = "conservative",
) -> UpgradePlan:
    """Build a complete, ordered, non-breaking UpgradePlan across all vulnerable packages."""
    working = graph.clone()
    warnings: list[str] = []

    # Ensure every scanned package exists in the working graph
    for p in scan_result.packages:
        working.add_node(p.name, p.version, p.ecosystem, group=p.group)

    orig_versions = {k: n.installed_version for k, n in working.nodes.items()}

    # Collect target vulnerabilities & active advisories according to strategy
    vuln_cves: dict[str, list[str]] = {}
    vuln_advisories: dict[str, list[VulnerabilityRecord]] = {}
    scan_pkg_map: dict[str, PackageScanResult] = {}
    target_keys: set[str] = set()
    for p in scan_result.packages:
        key = canonical_pkg_key(p.name, p.ecosystem)
        scan_pkg_map[key] = p
        active = [v for v in p.vulnerabilities if v.affects_installed_version]
        if not active:
            continue
        if strategy == "minimal":
            crit_high = [v for v in active if v.severity in ("CRITICAL", "HIGH")]
            if not crit_high:
                warnings.append(
                    f"Skipped {p.name}@{p.version} ({len(active)} MEDIUM/LOW advisories) due to strategy='minimal'."
                )
                continue
            selected = crit_high
        else:
            selected = active
        vuln_advisories[key] = selected
        vuln_cves[key] = [v.cve_id or v.id for v in selected]
        target_keys.add(key)

    if not target_keys:
        return UpgradePlan(
            strategy=strategy,
            total_steps=0,
            total_cves_fixed=0,
            risk_level="none",
            steps=[],
            unresolvable=[],
            warnings=warnings,
            combined_upgrade_command="",
            execution_order_note="No packages match upgrade criteria.",
        )

    prefer: Literal["highest", "lowest"] = "highest" if strategy == "aggressive" else "lowest"
    respect_root_range = strategy != "aggressive"

    planned: dict[str, _PlannedMutation] = {}
    unresolvable_reasons: dict[str, str] = {}

    topo_targets = working.topological_order(target_keys)
    for key in topo_targets:
        if key in planned:
            existing = planned[key]
            cves_check = await batch_check_versions_for_cves(
                client, existing.name, [existing.to_version], existing.ecosystem
            )
            adv_residual = any(
                advisory_affects_version(a, existing.to_version, existing.ecosystem)
                for a in vuln_advisories.get(key, [])
            )
            if existing.to_version not in cves_check and not adv_residual:
                for cve in vuln_cves.get(key, []):
                    if cve not in existing.cves_fixed:
                        existing.cves_fixed.append(cve)
                continue

        ok, err_msg = await _resolve_node_with_cascades(
            client,
            key,
            orig_versions,
            vuln_cves,
            working,
            planned,
            prefer=prefer,
            respect_root_range=respect_root_range,
            vuln_advisories=vuln_advisories,
        )
        if not ok:
            unresolvable_reasons[key] = err_msg

    # Second pass: parent upgrades later in Pass 1 (e.g. express@4.21.2) may have already fixed
    # or unblocked earlier failing transitive leaves (e.g. qs, send, cookie, path-to-regexp).
    if unresolvable_reasons:
        for key in list(unresolvable_reasons.keys()):
            if key in planned:
                existing = planned[key]
                cves_check = await batch_check_versions_for_cves(
                    client, existing.name, [existing.to_version], existing.ecosystem
                )
                adv_residual = any(
                    advisory_affects_version(a, existing.to_version, existing.ecosystem)
                    for a in vuln_advisories.get(key, [])
                )
                if existing.to_version not in cves_check and not adv_residual:
                    for cve in vuln_cves.get(key, []):
                        if cve not in existing.cves_fixed:
                            existing.cves_fixed.append(cve)
                    unresolvable_reasons.pop(key, None)
                    continue
            ok, err_msg = await _resolve_node_with_cascades(
                client,
                key,
                orig_versions,
                vuln_cves,
                working,
                planned,
                prefer=prefer,
                respect_root_range=respect_root_range,
                vuln_advisories=vuln_advisories,
            )
            if ok:
                unresolvable_reasons.pop(key, None)
            else:
                unresolvable_reasons[key] = err_msg

    # Final ordering: topological leaf-first order on the final mutated working graph
    final_order = working.topological_order(set(planned.keys()))
    ordered_mutations = [planned[k] for k in final_order if k in planned]

    # Verify all edges in the final working graph remain satisfied
    for k, node in working.nodes.items():
        for edge in node.edges_out:
            dep_node = working.get_node(edge.dependency, edge.ecosystem)
            if (
                dep_node
                and dep_node.installed_version
                and dep_node.installed_version != "latest"
                and not satisfies_constraint(dep_node.installed_version, edge.constraint, edge.ecosystem)
                and (k in planned or canonical_pkg_key(dep_node.name, edge.ecosystem) in planned)
            ):
                warnings.append(
                    f"Post-plan verification: {node.name}@{node.installed_version} expects "
                    f"{dep_node.name} {edge.constraint} (resolved {dep_node.installed_version})."
                )

    def _resolve_origin(pkg_key: str, pkg_name: str, eco: Ecosystem) -> tuple[bool, list[str]]:
        is_dir, parents, _chains = graph.parent_chains_of(pkg_name, eco)
        scan_rec = scan_pkg_map.get(pkg_key)
        if scan_rec and scan_rec.is_direct is not None and not graph.root_edges and not parents:
            return bool(scan_rec.is_direct), list(scan_rec.parent_packages)
        return is_dir, parents

    steps: list[UpgradeStep] = []
    all_fixed_cves: set[str] = set()
    max_risk: Literal["none", "low", "medium", "high"] = "none"

    for idx, mut in enumerate(ordered_mutations, start=1):
        adv_list = vuln_advisories.get(mut.pkg_key, [])
        if adv_list:
            remaining_advs = [
                a for a in adv_list if advisory_affects_version(a, mut.to_version, mut.ecosystem)
            ]
            remaining_ids = {a.cve_id or a.id for a in remaining_advs}
            effective_fixed = [c for c in mut.cves_fixed if c not in remaining_ids]
            remaining_count = len(remaining_advs)
        else:
            effective_fixed = list(mut.cves_fixed)
            remaining_count = 0

        is_dir, parents = _resolve_origin(mut.pkg_key, mut.name, mut.ecosystem)
        all_fixed_cves.update(effective_fixed)
        if _RISK_ORDER[mut.risk] > _RISK_ORDER[max_risk]:
            max_risk = mut.risk

        step_alts: list[AlternativePackage] = list(mut.alternatives)
        if mut.breaking_changes and not step_alts and is_dir:
            try:
                step_alts = await search_alternatives_v2(
                    client, mut.name, mut.ecosystem, graph=working, limit=3
                )
            except Exception:
                step_alts = []

        steps.append(
            UpgradeStep(
                order=idx,
                package=mut.name,
                ecosystem=mut.ecosystem,
                from_version=mut.from_version,
                to_version=mut.to_version,
                reason=mut.reason,
                upgrade_command=_upgrade_cmd(mut.name, mut.to_version, mut.ecosystem),
                rollback_command=_rollback_cmd(mut.name, mut.from_version, mut.ecosystem),
                risk=mut.risk,
                cves_fixed=effective_fixed,
                breaking_changes=mut.breaking_changes,
                consumers_checked=mut.consumers_checked,
                cves_remaining_count=remaining_count,
                simulation=mut.simulation,
                alternatives=step_alts,
                is_direct=is_dir,
                parent_packages=parents,
            )
        )

    unresolvable_list: list[UnresolvablePackage] = []
    for key, reason in unresolvable_reasons.items():
        node = graph.nodes.get(key) or working.nodes.get(key)
        if not node:
            continue
        is_dir, parents = _resolve_origin(key, node.name, node.ecosystem)
        # Never suggest replacement libraries (npm uninstall) for internal transitive dependencies
        alts: list[AlternativePackage] = []
        if is_dir:
            alts = await search_alternatives_v2(client, node.name, node.ecosystem, graph=working, limit=3)

        if is_dir:
            alt_suggestion = (
                f"Consider migrating to '{alts[0].name}'."
                if alts
                else f"Review major upgrade or pin '{node.name}' safely."
            )
        else:
            parent_label = ", ".join(parents[:2]) if parents else "upstream parent"
            alt_suggestion = (
                f"Transitive dependency pulled by '{parent_label}'. Upgrade the parent package or add a "
                f"dependency override / constraint without uninstalling it directly."
            )

        unresolvable_list.append(
            UnresolvablePackage(
                package=node.name,
                current_version=node.installed_version,
                ecosystem=node.ecosystem,
                reason=reason,
                suggestion=alt_suggestion,
                alternatives=alts,
                is_direct=is_dir,
                parent_packages=parents,
                blocking_reason_summary=summarize_blocking_reason(node.name, reason, parents),
            )
        )

    if unresolvable_list:
        max_risk = "high"

    combined_cmd = _combined_command(steps)
    note = (
        f"Execute steps in order (leaf dependencies first) or run the atomic combined command: `{combined_cmd}`."
        if steps
        else "Manual remediation required for unresolvable packages."
    )

    return UpgradePlan(
        strategy=strategy,
        total_steps=len(steps),
        total_cves_fixed=len(all_fixed_cves),
        risk_level=max_risk,
        steps=steps,
        unresolvable=unresolvable_list,
        warnings=warnings,
        combined_upgrade_command=combined_cmd,
        execution_order_note=note,
    )
