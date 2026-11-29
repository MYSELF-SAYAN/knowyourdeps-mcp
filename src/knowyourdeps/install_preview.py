"""Pre-install dependency tree predictor & workspace conflict analyzer (npm & PyPI)."""

import asyncio
import re
from collections import deque

import httpx

from knowyourdeps.config import settings
from knowyourdeps.constraints import (
    build_marker_environment,
    highest_satisfying,
    is_prerelease_version,
    parse_pep508_dependency,
    ranges_are_compatible,
    satisfies_all,
    satisfies_constraint,
    sort_versions,
)
from knowyourdeps.graph import (
    ROOT_NODE,
    DependencyGraph,
    _extract_npm_edges_from_info,
    build_dependency_graph,
    canonical_pkg_key,
    resolve_best_matching_version,
)
from knowyourdeps.models import (
    Ecosystem,
    ExistingPackageImpact,
    InstallConflict,
    InstallPlacement,
    InstallPreviewResult,
    PredictedDependencyNode,
    PreviewInstallInput,
)
from knowyourdeps.providers.deps_dev import query_deps_dev_dependencies
from knowyourdeps.providers.npm import get_npm_version_metadata, get_npm_versions
from knowyourdeps.providers.osv import batch_check_versions_for_cves
from knowyourdeps.providers.pypi import get_pypi_version_metadata, get_pypi_versions
from knowyourdeps.visualizer import generate_install_preview_mermaid

_MAX_PREVIEW_NODES = 120
_RANGE_TOKENS = ("^", "~", ">", "<", "*", "x", "X", "|", " ", ",")


def _is_range_spec(spec: str) -> bool:
    s = (spec or "").strip()
    if not s or s in ("*", "latest"):
        return True
    if s.startswith(("==", "===")):
        return any(tok in s[2:] for tok in ("*", "<", ">", ","))
    return any(tok in s for tok in _RANGE_TOKENS)


def _floor_from_spec(spec: str) -> str | None:
    m = re.search(r"(\d+(?:\.\d+)+[0-9A-Za-z.-]*)", spec or "")
    return m.group(1) if m else None


async def _fetch_edges_and_skipped(
    client: httpx.AsyncClient,
    pkg_name: str,
    version: str,
    ecosystem: Ecosystem,
    *,
    extras: list[str] | None,
    marker_env: dict[str, str],
) -> tuple[list[tuple[str, str, str]], list[str]]:
    """Fetch active dependency edges plus any skipped optional peers or environment-marker-filtered items."""
    if not version or version == "latest":
        return [], []

    edges: list[tuple[str, str, str]] = []
    skipped: list[str] = []

    if ecosystem == "npm":
        ver_meta = await get_npm_version_metadata(client, pkg_name, version)
        if isinstance(ver_meta, dict):
            raw_edges = _extract_npm_edges_from_info(ver_meta, include_optional_peers=True)
            for dep_name, dep_spec, dep_type in raw_edges:
                if dep_type == "optionalPeerDependencies":
                    skipped.append(f"{dep_name} ({dep_spec}) skipped: optional peerDependency of {pkg_name}@{version}")
                else:
                    edges.append((dep_name, dep_spec, dep_type))
            return edges, skipped
    else:
        ver_meta = await get_pypi_version_metadata(client, pkg_name, version)
        if isinstance(ver_meta, dict):
            requires = ver_meta.get("info", {}).get("requires_dist") or []
            active_extras = set(extras or [])
            for req_str in requires:
                if not isinstance(req_str, str):
                    continue
                parsed = parse_pep508_dependency(req_str, active_extras=active_extras, marker_env=marker_env)
                if parsed:
                    dep_name, spec, is_opt = parsed
                    edges.append((dep_name, spec, "optionalDependencies" if is_opt else "dependencies"))
                else:
                    skipped.append(f"Skipped '{req_str}' (marker/extra inactive for {pkg_name}@{version})")
            return edges, skipped

    # Fallback to deps.dev 1-hop edges when registry packument unavailable
    dd = await query_deps_dev_dependencies(client, pkg_name, version, ecosystem)
    if isinstance(dd, dict):
        nodes = dd.get("nodes", [])
        edges_raw = dd.get("edges", [])
        if isinstance(nodes, list) and isinstance(edges_raw, list):
            for edge in edges_raw:
                if not isinstance(edge, dict) or edge.get("fromNode") != 0:
                    continue
                to_idx = edge.get("toNode")
                if not isinstance(to_idx, int) or to_idx >= len(nodes):
                    continue
                ver_key = nodes[to_idx].get("versionKey", {})
                dep_name = ver_key.get("name")
                req_spec = edge.get("requirement") or ver_key.get("version") or "*"
                if dep_name:
                    edges.append((str(dep_name), str(req_spec), "dependencies"))
    return edges, skipped


async def _resolve_target_version(
    client: httpx.AsyncClient,
    pkg_name: str,
    requested_spec: str,
    ecosystem: Ecosystem,
) -> tuple[str | None, list[str]]:
    notes: list[str] = []
    avail = (
        await get_npm_versions(client, pkg_name)
        if ecosystem == "npm"
        else await get_pypi_versions(client, pkg_name)
    )
    clean_req = (requested_spec or "").strip().lstrip("v=")
    if ecosystem == "pypi" and clean_req.startswith("=="):
        clean_req = clean_req[2:].strip()

    if clean_req and clean_req not in ("*", "latest") and not _is_range_spec(requested_spec):
        if not avail or clean_req in avail:
            return clean_req, notes
        # Allow matching exact specifier even if normalized form differs slightly
        matched = highest_satisfying(avail, [requested_spec], ecosystem, include_prerelease=True)
        if matched:
            return matched, notes
        notes.append(f"Version '{clean_req}' was not found in published {ecosystem} releases.")
        return clean_req, notes

    if avail:
        chosen = highest_satisfying(avail, [requested_spec or "*"], ecosystem)
        if not chosen:
            chosen = highest_satisfying(avail, [requested_spec or "*"], ecosystem, include_prerelease=True)
        if not chosen and not is_prerelease_version(avail[0], ecosystem):
            sorted_all = sort_versions(avail, ecosystem, descending=True)
            chosen = sorted_all[0] if sorted_all else None
        if chosen:
            return chosen, notes

    floor = _floor_from_spec(requested_spec)
    if floor:
        notes.append(f"Registry list unavailable; resolved using constraint floor '{floor}'.")
        return floor, notes
    return None, [f"Could not find published versions for '{pkg_name}' in {ecosystem} registry."]


async def preview_package_install(
    client: httpx.AsyncClient,
    input_data: PreviewInstallInput,
) -> InstallPreviewResult:
    """Predict full transitive install tree (`A -> B -> C -> D`), workspace conflicts, hoisting/nesting, and CVEs."""
    pkg_name = input_data.package_name.strip()
    eco = input_data.ecosystem
    requested_spec = (input_data.target_version or "").strip() or "*"
    marker_env = build_marker_environment(
        python_version=input_data.python_version,
        sys_platform=input_data.platform,
    )

    has_workspace = bool(
        input_data.installed_packages or input_data.lockfile_content is not None or input_data.manifest_content is not None
    )
    current_graph: DependencyGraph = await build_dependency_graph(
        packages=input_data.installed_packages,
        lockfile_content=input_data.lockfile_content,
        manifest_content=input_data.manifest_content,
        client=client if has_workspace else None,
        populate_from_registry=has_workspace,
        recursive=False,
        marker_env=marker_env,
    )

    existing_target = current_graph.get_node(pkg_name, eco)
    already_installed_ver = existing_target.installed_version if existing_target else None

    resolved_ver, warnings = await _resolve_target_version(client, pkg_name, requested_spec, eco)
    if not resolved_ver:
        return InstallPreviewResult(
            package=pkg_name,
            requested_spec=requested_spec,
            resolved_version=None,
            ecosystem=eco,
            already_installed_version=already_installed_ver,
            install_verdict="CONFLICT_BLOCKED",
            summary=f"Unable to resolve a compatible release of '{pkg_name}' matching '{requested_spec}' in {eco}.",
            warnings=warnings,
        )

    conflicts: list[InstallConflict] = []
    skipped_all: list[str] = []
    impact_map: dict[str, ExistingPackageImpact] = {}

    # Check engine / requires_python compatibility for target root package
    if eco == "pypi" and input_data.python_version:
        ver_meta = await get_pypi_version_metadata(client, pkg_name, resolved_ver)
        req_py = ver_meta.get("info", {}).get("requires_python") if isinstance(ver_meta, dict) else None
        if req_py and not satisfies_constraint(input_data.python_version, str(req_py), "pypi"):
            conflicts.append(
                InstallConflict(
                    package=pkg_name,
                    ecosystem="pypi",
                    conflict_type="engine_mismatch",
                    required_by_new=f"{pkg_name}@{resolved_ver}",
                    constraint_new=f"python {req_py}",
                    conflicting_existing=f"target Python {input_data.python_version}",
                    constraint_existing=input_data.python_version,
                    explanation=f"{pkg_name}@{resolved_ver} requires Python '{req_py}', incompatible with target Python {input_data.python_version}.",
                    resolution_hint=f"Choose an older release of {pkg_name} or upgrade Python to satisfy '{req_py}'.",
                    blocking=True,
                )
            )
    elif eco == "npm":
        npm_meta = await get_npm_version_metadata(client, pkg_name, resolved_ver)
        engines = npm_meta.get("engines") if isinstance(npm_meta, dict) else None
        if isinstance(engines, dict) and engines.get("node"):
            warnings.append(f"{pkg_name}@{resolved_ver} declares Node engine requirement: `{engines['node']}`.")

    # Check whether existing third-party consumers in current_graph forbid target@resolved_ver
    root_existing_cons = current_graph.consumers_of(pkg_name, eco, include_root=True)
    for edge in root_existing_cons:
        if not satisfies_constraint(resolved_ver, edge.constraint, eco):
            if edge.consumer == ROOT_NODE:
                conflicts.append(
                    InstallConflict(
                        package=pkg_name,
                        ecosystem=eco,
                        conflict_type="manifest_pin_conflict",
                        required_by_new="requested install",
                        constraint_new=resolved_ver,
                        conflicting_existing="project manifest",
                        constraint_existing=edge.constraint,
                        explanation=f"Your project manifest currently constrains '{pkg_name}' to '{edge.constraint}', which excludes {resolved_ver}.",
                        resolution_hint=f"Installing {pkg_name}@{resolved_ver} explicitly will update that direct manifest constraint.",
                        blocking=False,
                    )
                )
            elif eco == "pypi":
                cons_node = current_graph.get_node(edge.consumer, eco)
                cons_lbl = f"{edge.consumer}@{cons_node.installed_version}" if cons_node else edge.consumer
                conflicts.append(
                    InstallConflict(
                        package=pkg_name,
                        ecosystem="pypi",
                        conflict_type="pypi_resolution_conflict",
                        required_by_new="requested install",
                        constraint_new=resolved_ver,
                        conflicting_existing=cons_lbl,
                        constraint_existing=edge.constraint,
                        explanation=f"Installed package {cons_lbl} requires {pkg_name} {edge.constraint}, conflicting with {resolved_ver}.",
                        resolution_hint=f"Pick a version satisfying '{edge.constraint}' or upgrade {edge.consumer} together.",
                        blocking=True,
                    )
                )

    # Multi-hop BFS expansion across A -> B -> C -> D
    root_key = canonical_pkg_key(pkg_name, eco)
    nodes_by_key: dict[str, PredictedDependencyNode] = {
        root_key: PredictedDependencyNode(
            name=pkg_name,
            resolved_version=resolved_ver,
            constraint=requested_spec,
            depth=0,
            ecosystem=eco,
            dep_type="direct",
            placement="target",
            pulled_by=["your install request"],
            conflicts_with=[c.conflicting_existing for c in conflicts if c.package == pkg_name],
        )
    }

    constraints_seen: dict[str, list[tuple[str, str, str]]] = {}
    edge_pairs: list[tuple[str, str]] = []
    chains: list[str] = []
    visited_states: set[tuple[str, str]] = {(root_key, resolved_ver)}
    queue: deque[tuple[str, str, int, list[str]]] = deque(
        [(pkg_name, resolved_ver, 0, [f"{pkg_name}@{resolved_ver}"])]
    )
    max_depth_reached = 0
    truncated = 0

    while queue:
        curr_name, curr_ver, depth, path = queue.popleft()
        max_depth_reached = max(max_depth_reached, depth)
        if depth >= input_data.max_depth:
            if len(path) > 1:
                chain_str = " -> ".join(path)
                if chain_str not in chains:
                    chains.append(chain_str)
            continue

        extras_for_hop = input_data.extras if depth == 0 else None
        child_edges, skipped = await _fetch_edges_and_skipped(
            client,
            curr_name,
            curr_ver,
            eco,
            extras=extras_for_hop,
            marker_env=marker_env,
        )
        skipped_all.extend(skipped)

        if not child_edges and len(path) > 1:
            chain_str = " -> ".join(path)
            if chain_str not in chains:
                chains.append(chain_str)

        parent_label = f"{curr_name}@{curr_ver}"
        for dep_name, dep_spec, dep_type in child_edges:
            if dep_type in ("optionalDependencies", "optionalPeerDependencies") and depth > 0:
                continue

            dep_key = canonical_pkg_key(dep_name, eco)
            edge_pairs.append((curr_name, dep_name))
            constraints_seen.setdefault(dep_key, []).append((parent_label, dep_spec, dep_type))
            cand_specs = [s for _, s, _ in constraints_seen[dep_key]]

            # Check existing node in baseline workspace
            existing = current_graph.get_node(dep_name, eco)
            existing_cons = current_graph.consumers_of(dep_name, eco, include_root=True)
            existing_specs = [e.constraint for e in existing_cons]
            existing_labels = [
                (
                    f"{e.consumer}@{cons_n.installed_version}"
                    if e.consumer != ROOT_NODE and (cons_n := current_graph.get_node(e.consumer, eco))
                    else ("project manifest" if e.consumer == ROOT_NODE else e.consumer)
                )
                for e in existing_cons
            ]

            if dep_key not in nodes_by_key and len(nodes_by_key) >= _MAX_PREVIEW_NODES:
                truncated += 1
                continue

            placement: InstallPlacement
            node_conflicts: list[str] = []
            resolved_child_ver: str | None = None
            conflict_notes = ""

            if existing is not None:
                inst_ver = existing.installed_version
                if satisfies_all(inst_ver, cand_specs, eco):
                    resolved_child_ver = inst_ver
                    placement = "reused_existing"
                    impact_map.setdefault(
                        dep_key,
                        ExistingPackageImpact(
                            package=dep_name,
                            installed_version=inst_ver,
                            new_version=inst_ver,
                            ecosystem=eco,
                            impact_type="reused",
                            reason=f"Already installed at {inst_ver}, which satisfies {parent_label} ({dep_spec}).",
                        ),
                    )
                else:
                    combined = cand_specs + existing_specs
                    compatible_with_existing = ranges_are_compatible(combined, eco)
                    shared_ver = (
                        await resolve_best_matching_version(client, dep_name, combined, eco)
                        if compatible_with_existing
                        else None
                    )
                    if shared_ver:
                        resolved_child_ver = shared_ver
                        placement = "upgraded_existing"
                        impact_map[dep_key] = ExistingPackageImpact(
                            package=dep_name,
                            installed_version=inst_ver,
                            new_version=shared_ver,
                            ecosystem=eco,
                            impact_type="upgraded",
                            reason=f"Existing consumers allow bumping {inst_ver} -> {shared_ver} to satisfy {parent_label} ({dep_spec}).",
                        )
                    else:
                        # Conflict with currently installed version / consumers
                        resolved_child_ver = await resolve_best_matching_version(client, dep_name, cand_specs, eco)
                        if not resolved_child_ver:
                            resolved_child_ver = _floor_from_spec(dep_spec)
                        blocker_lbl = ", ".join(existing_labels[:2]) or f"installed {dep_name}@{inst_ver}"
                        blocker_spec = ", ".join(existing_specs[:2]) or f"=={inst_ver}"

                        if eco == "npm" and dep_type == "peerDependencies":
                            placement = "peer_conflict"
                            node_conflicts.append(blocker_lbl)
                            impact_map[dep_key] = ExistingPackageImpact(
                                package=dep_name,
                                installed_version=inst_ver,
                                new_version=resolved_child_ver,
                                ecosystem="npm",
                                impact_type="peer_conflict",
                                reason=f"Peer mismatch: {parent_label} requires peer {dep_name} {dep_spec}, but workspace uses {inst_ver}.",
                            )
                            conflicts.append(
                                InstallConflict(
                                    package=dep_name,
                                    ecosystem="npm",
                                    conflict_type="peer_dependency_mismatch",
                                    required_by_new=parent_label,
                                    constraint_new=dep_spec,
                                    conflicting_existing=blocker_lbl,
                                    constraint_existing=blocker_spec,
                                    explanation=f"npm ERESOLVE risk: {parent_label} requires peerDependency {dep_name} '{dep_spec}', conflicting with {blocker_lbl} ({inst_ver}).",
                                    resolution_hint=f"Upgrade {dep_name} (if compatible), choose another {pkg_name} version, or review peer requirements.",
                                    blocking=True,
                                )
                            )
                        elif eco == "npm":
                            placement = "nested_duplicate"
                            node_conflicts.append(blocker_lbl)
                            impact_map[dep_key] = ExistingPackageImpact(
                                package=dep_name,
                                installed_version=inst_ver,
                                new_version=resolved_child_ver,
                                ecosystem="npm",
                                impact_type="nested_duplicate",
                                reason=f"npm keeps {dep_name}@{inst_ver} hoisted and installs private nested {dep_name}@{resolved_child_ver} inside node_modules.",
                            )
                            conflicts.append(
                                InstallConflict(
                                    package=dep_name,
                                    ecosystem="npm",
                                    conflict_type="npm_nested_duplication",
                                    required_by_new=parent_label,
                                    constraint_new=dep_spec,
                                    conflicting_existing=blocker_lbl,
                                    constraint_existing=blocker_spec,
                                    explanation=f"Hoisted {dep_name}@{inst_ver} does not satisfy {parent_label} ({dep_spec}); npm will install a second nested copy ({resolved_child_ver}).",
                                    resolution_hint="Increases bundle size slightly; harmless at runtime unless singleton/stateful library.",
                                    blocking=False,
                                )
                            )
                            conflict_notes = f"Nested duplicate beside hoisted {inst_ver}"
                        else:
                            placement = "resolution_conflict"
                            node_conflicts.append(blocker_lbl)
                            impact_map[dep_key] = ExistingPackageImpact(
                                package=dep_name,
                                installed_version=inst_ver,
                                new_version=resolved_child_ver,
                                ecosystem="pypi",
                                impact_type="version_conflict",
                                reason=f"Python environment conflict: {parent_label} needs {dep_spec}, but {blocker_lbl} locks {blocker_spec}.",
                            )
                            conflicts.append(
                                InstallConflict(
                                    package=dep_name,
                                    ecosystem="pypi",
                                    conflict_type="pypi_resolution_conflict",
                                    required_by_new=parent_label,
                                    constraint_new=dep_spec,
                                    conflicting_existing=blocker_lbl,
                                    constraint_existing=blocker_spec,
                                    explanation=f"pip/uv cannot co-install {dep_name} '{dep_spec}' (for {parent_label}) alongside {blocker_lbl} ({blocker_spec}).",
                                    resolution_hint=f"Install into a separate virtualenv, or upgrade/loosen {blocker_lbl}.",
                                    blocking=True,
                                )
                            )
            else:
                # Brand-new dependency not currently in project
                if not ranges_are_compatible(cand_specs, eco):
                    resolved_child_ver = _floor_from_spec(dep_spec)
                    if eco == "pypi":
                        placement = "resolution_conflict"
                        conflicts.append(
                            InstallConflict(
                                package=dep_name,
                                ecosystem="pypi",
                                conflict_type="pypi_resolution_conflict",
                                required_by_new=parent_label,
                                constraint_new=dep_spec,
                                conflicting_existing=constraints_seen[dep_key][0][0],
                                constraint_existing=constraints_seen[dep_key][0][1],
                                explanation=f"Disjoint internal constraints on '{dep_name}' across {parent_label} and {constraints_seen[dep_key][0][0]}.",
                                resolution_hint="Review version pin on the candidate package.",
                                blocking=True,
                            )
                        )
                    else:
                        placement = "nested_duplicate"
                else:
                    resolved_child_ver = await resolve_best_matching_version(client, dep_name, cand_specs, eco)
                    if not resolved_child_ver:
                        resolved_child_ver = _floor_from_spec(dep_spec)
                    if eco == "npm":
                        placement = "peer_auto_install" if dep_type == "peerDependencies" else "new_hoisted"
                    else:
                        placement = "new_shared"

            # Record or merge node in predicted_dependencies
            if dep_key in nodes_by_key:
                node_rec = nodes_by_key[dep_key]
                if parent_label not in node_rec.pulled_by:
                    node_rec.pulled_by.append(parent_label)
                for nc in node_conflicts:
                    if nc not in node_rec.conflicts_with:
                        node_rec.conflicts_with.append(nc)
                if placement in ("peer_conflict", "resolution_conflict", "nested_duplicate", "upgraded_existing"):
                    node_rec.placement = placement
                    if resolved_child_ver:
                        node_rec.resolved_version = resolved_child_ver
            else:
                nodes_by_key[dep_key] = PredictedDependencyNode(
                    name=dep_name,
                    resolved_version=resolved_child_ver,
                    constraint=dep_spec,
                    depth=depth + 1,
                    ecosystem=eco,
                    dep_type=dep_type,
                    placement=placement,
                    pulled_by=[parent_label],
                    conflicts_with=node_conflicts,
                    notes=conflict_notes,
                )

            if (
                resolved_child_ver
                and resolved_child_ver != "latest"
                and (dep_key, resolved_child_ver) not in visited_states
            ):
                visited_states.add((dep_key, resolved_child_ver))
                queue.append((dep_name, resolved_child_ver, depth + 1, [*path, f"{dep_name}@{resolved_child_ver}"]))

    predicted_nodes = list(nodes_by_key.values())

    # Batch OSV CVE scan across target + predicted sub-dependencies
    if input_data.scan_cves and predicted_nodes:
        sem = asyncio.Semaphore(settings.max_concurrent_requests)

        async def _check_node_cves(p_node: PredictedDependencyNode) -> None:
            if not p_node.resolved_version or p_node.resolved_version == "latest":
                return
            async with sem:
                try:
                    cves = await batch_check_versions_for_cves(
                        client, p_node.name, [p_node.resolved_version], p_node.ecosystem
                    )
                    hits = cves.get(p_node.resolved_version, [])
                    p_node.cve_ids = hits
                    p_node.cve_count = len(hits)
                except Exception:
                    pass

        await asyncio.gather(*(_check_node_cves(pn) for pn in predicted_nodes))

    # Counts exclude root target for new/reused sub-dependency totals unless target is fresh
    sub_nodes = [n for n in predicted_nodes if n.depth > 0]
    new_count = sum(1 for n in sub_nodes if n.placement in ("new_hoisted", "new_shared", "peer_auto_install"))
    reused_count = sum(1 for n in sub_nodes if n.placement == "reused_existing")
    upgraded_count = sum(1 for n in sub_nodes if n.placement == "upgraded_existing")
    nested_count = sum(1 for n in sub_nodes if n.placement == "nested_duplicate")
    # Also include the target itself in total CVE exposure check
    total_cves = sum(n.cve_count for n in predicted_nodes)

    blocking_conflicts = [c for c in conflicts if c.blocking]
    if blocking_conflicts:
        verdict = "CONFLICT_BLOCKED"
    elif total_cves > 0:
        verdict = "RISKY_CVES_DETECTED"
    elif upgraded_count > 0 or nested_count > 0 or conflicts:
        verdict = "CAUTION_UPDATES_OR_DUPLICATES"
    else:
        verdict = "SAFE_TO_INSTALL"

    # Build deduplicated readable conflict list
    summary = (
        f"Installing {pkg_name}@{resolved_ver} ({eco}) traverses {max_depth_reached} level(s), "
        f"adds {new_count} new transitive package(s), reuses {reused_count} existing package(s), "
        f"triggers {upgraded_count} upgrade(s) and {nested_count} nested duplicate(s), "
        f"with {len(blocking_conflicts)} blocking conflict(s) and {total_cves} OSV CVE(s) across the predicted tree."
    )

    mermaid_out = None
    if input_data.include_mermaid:
        mermaid_out = generate_install_preview_mermaid(
            pkg_name,
            resolved_ver,
            eco,
            predicted_nodes,
            edge_pairs,
        )

    return InstallPreviewResult(
        package=pkg_name,
        requested_spec=requested_spec,
        resolved_version=resolved_ver,
        ecosystem=eco,
        already_installed_version=already_installed_ver,
        install_verdict=verdict,  # type: ignore[arg-type]
        summary=summary,
        total_new_packages=new_count,
        total_reused_packages=reused_count,
        total_upgraded_packages=upgraded_count,
        total_nested_duplicates=nested_count,
        total_conflicts=len(conflicts),
        total_predicted_cves=total_cves,
        max_depth_reached=max_depth_reached,
        truncated_count=truncated,
        predicted_dependencies=predicted_nodes,
        existing_impact=list(impact_map.values()),
        conflicts=conflicts,
        skipped_by_markers_or_optional=skipped_all[:25],
        dependency_chains=chains[:20],
        mermaid_diagram=mermaid_out,
        warnings=warnings,
    )
