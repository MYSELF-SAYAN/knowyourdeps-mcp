"""Upgrade impact simulator: detects consumer breakage, downstream breakage, transitive CVEs, and cascades."""

import httpx

from knowyourdeps.constraints import highest_satisfying, satisfies_constraint, sort_versions
from knowyourdeps.graph import (
    DependencyGraph,
    canonical_pkg_key,
    fetch_version_dependencies,
)
from knowyourdeps.models import (
    BrokenConsumer,
    CascadeStep,
    Ecosystem,
    NewTransitiveDep,
    SimulationResult,
)
from knowyourdeps.providers.osv import batch_check_versions_for_cves
from knowyourdeps.resolver import find_best_safe_version, get_available_versions
from knowyourdeps.semver_utils import compare_ecosystem_versions

_MAX_CASCADE_DEPTH = 4


async def _find_consumer_upgrade_for_target(
    client: httpx.AsyncClient,
    consumer_name: str,
    consumer_current: str,
    target_pkg: str,
    target_version: str,
    ecosystem: Ecosystem,
) -> tuple[str | None, list[tuple[str, str, str]]]:
    """Search higher CVE-free versions of `consumer_name` that accept `target_pkg@target_version`."""
    versions = await get_available_versions(client, consumer_name, ecosystem)
    if not versions:
        return None, []

    newer = [
        v
        for v in sort_versions(versions, ecosystem, descending=False)
        if compare_ecosystem_versions(v, consumer_current, ecosystem) > 0
    ]
    if not newer:
        return None, []

    # Check CVE cleanliness across candidate consumer versions (check smallest bumps first, capped for speed)
    candidates_slice = newer[:30]
    cves = await batch_check_versions_for_cves(client, consumer_name, candidates_slice, ecosystem)
    target_key = canonical_pkg_key(target_pkg, ecosystem)

    for cand_ver in candidates_slice:
        if cand_ver in cves:
            continue
        deps = await fetch_version_dependencies(client, consumer_name, cand_ver, ecosystem)
        for dep_name, dep_constraint, _ in deps:
            if canonical_pkg_key(dep_name, ecosystem) == target_key and satisfies_constraint(
                target_version, dep_constraint, ecosystem
            ):
                return cand_ver, deps
    return None, []


async def simulate_upgrade(
    client: httpx.AsyncClient,
    package_name: str,
    current_version: str,
    target_version: str,
    ecosystem: Ecosystem,
    graph: DependencyGraph,
    *,
    _depth: int = 0,
    _visited: set[str] | None = None,
) -> SimulationResult:
    """Simulate upgrading `package_name` from `current_version` to `target_version`.

    Evaluates:
    1. Whether `target_version` introduces new CVEs on itself
    2. Upstream consumer breakage (existing sibling dependents rejecting `target_version`)
    3. Downstream dependency breakage (`target_version` requiring newer installed dependencies)
    4. Newly pulled transitive dependencies and any CVEs they introduce
    5. Recursive cascading breakage chains (A -> B -> C)
    """
    visited = set(_visited or set())
    visited.add(canonical_pkg_key(package_name, ecosystem))

    notes: list[str] = []
    broken_consumers: list[BrokenConsumer] = []
    broken_dependencies: list[BrokenConsumer] = []
    new_transitive_deps: list[NewTransitiveDep] = []
    new_cves_introduced: list[str] = []
    cascading_chain: list[CascadeStep] = []

    # 1. Check CVEs on current vs target version
    pkg_cves = await batch_check_versions_for_cves(
        client,
        package_name,
        [v for v in (current_version, target_version) if v and v != "latest"],
        ecosystem,
    )
    current_cves = set(pkg_cves.get(current_version, []))
    target_cves = pkg_cves.get(target_version, [])
    for adv in target_cves:
        if adv not in current_cves:
            new_cves_introduced.append(f"{adv} ({package_name}@{target_version})")
    if target_cves:
        residual = [c for c in target_cves if c in current_cves]
        if residual:
            notes.append(f"Target {package_name}@{target_version} still remains affected by {', '.join(residual)}.")

    # 2. Fetch current and target dependencies
    target_deps = await fetch_version_dependencies(client, package_name, target_version, ecosystem)
    existing_edges = graph.dependencies_of(package_name, ecosystem)
    if existing_edges:
        current_dep_keys = {canonical_pkg_key(e.dependency, ecosystem) for e in existing_edges}
    elif current_version and current_version != "latest":
        curr_deps = await fetch_version_dependencies(client, package_name, current_version, ecosystem)
        current_dep_keys = {canonical_pkg_key(d[0], ecosystem) for d in curr_deps}
    else:
        current_dep_keys = set()

    # 3. Upstream consumer breakage (third-party consumers in graph)
    for edge in graph.consumers_of(package_name, ecosystem, include_root=False):
        if not satisfies_constraint(target_version, edge.constraint, ecosystem):
            cons_node = graph.get_node(edge.consumer, ecosystem)
            cons_ver = cons_node.installed_version if cons_node else "unknown"
            broken_consumers.append(
                BrokenConsumer(
                    package=edge.consumer,
                    current_version=cons_ver,
                    constraint=edge.constraint,
                    required_by=f"{edge.consumer}@{cons_ver}",
                )
            )

    # Check non-exact root manifest constraints as advisory notes
    for edge in graph.consumers_of(package_name, ecosystem, include_root=True):
        if edge.consumer == "__root__" and not satisfies_constraint(target_version, edge.constraint, ecosystem):
            notes.append(f"Target {target_version} falls outside root manifest constraint '{edge.constraint}'.")

    # 4. Downstream breakage & new transitive dependency CVE checks
    for dep_name, new_constraint, _dep_type in target_deps:
        dep_key = canonical_pkg_key(dep_name, ecosystem)
        installed_node = graph.get_node(dep_name, ecosystem)

        if installed_node and installed_node.installed_version and installed_node.installed_version != "latest":
            if not satisfies_constraint(installed_node.installed_version, new_constraint, ecosystem):
                broken_dependencies.append(
                    BrokenConsumer(
                        package=installed_node.name,
                        current_version=installed_node.installed_version,
                        constraint=new_constraint,
                        required_by=f"{package_name}@{target_version}",
                    )
                )
        elif dep_key not in current_dep_keys and installed_node is None:
            # Newly introduced transitive dependency — resolve likely version & check for CVEs
            dep_versions = await get_available_versions(client, dep_name, ecosystem)
            resolved_ver = highest_satisfying(dep_versions, [new_constraint], ecosystem) if dep_versions else None
            dep_cves: list[str] = []
            if resolved_ver:
                ver_cves = await batch_check_versions_for_cves(client, dep_name, [resolved_ver], ecosystem)
                dep_cves = ver_cves.get(resolved_ver, [])
            for cve in dep_cves:
                new_cves_introduced.append(f"{cve} ({dep_name}@{resolved_ver})")
            new_transitive_deps.append(
                NewTransitiveDep(
                    name=dep_name,
                    version=resolved_ver or new_constraint,
                    ecosystem=ecosystem,
                    has_cves=bool(dep_cves),
                    cve_ids=dep_cves,
                )
            )

    # 5. Cascade chain discovery (both downstream & upstream)
    if _depth < _MAX_CASCADE_DEPTH and (broken_dependencies or broken_consumers):
        sim_graph = graph.clone()
        sim_graph.update_node_version(package_name, ecosystem, target_version, target_deps)

        for b_dep in broken_dependencies:
            b_key = canonical_pkg_key(b_dep.package, ecosystem)
            if b_key in visited:
                continue
            safe_res = await find_best_safe_version(
                client,
                b_dep.package,
                b_dep.current_version,
                ecosystem,
                sim_graph,
                prefer="lowest",
                extra_constraints=[(f"{package_name}@{target_version}", b_dep.constraint)],
            )
            cascading_chain.append(
                CascadeStep(
                    package=b_dep.package,
                    from_version=b_dep.current_version,
                    to_version=safe_res.best_safe_version,
                    reason=(
                        f"{package_name}@{target_version} requires {b_dep.package} {b_dep.constraint}, "
                        f"breaking installed {b_dep.current_version}"
                    ),
                )
            )
            if safe_res.best_safe_version:
                nested = await simulate_upgrade(
                    client,
                    b_dep.package,
                    b_dep.current_version,
                    safe_res.best_safe_version,
                    ecosystem,
                    sim_graph,
                    _depth=_depth + 1,
                    _visited=visited,
                )
                cascading_chain.extend(nested.cascading_chain)
                for n_cve in nested.new_cves_introduced:
                    if n_cve not in new_cves_introduced:
                        new_cves_introduced.append(n_cve)

        for b_cons in broken_consumers:
            b_key = canonical_pkg_key(b_cons.package, ecosystem)
            if b_key in visited:
                continue
            next_cons_ver, _ = await _find_consumer_upgrade_for_target(
                client,
                b_cons.package,
                b_cons.current_version,
                package_name,
                target_version,
                ecosystem,
            )
            cascading_chain.append(
                CascadeStep(
                    package=b_cons.package,
                    from_version=b_cons.current_version,
                    to_version=next_cons_ver,
                    reason=(
                        f"{b_cons.package}@{b_cons.current_version} constrains {package_name} "
                        f"to '{b_cons.constraint}', incompatible with {target_version}"
                    ),
                )
            )
            if next_cons_ver:
                nested = await simulate_upgrade(
                    client,
                    b_cons.package,
                    b_cons.current_version,
                    next_cons_ver,
                    ecosystem,
                    sim_graph,
                    _depth=_depth + 1,
                    _visited=visited,
                )
                cascading_chain.extend(nested.cascading_chain)
                for n_cve in nested.new_cves_introduced:
                    if n_cve not in new_cves_introduced:
                        new_cves_introduced.append(n_cve)

    is_safe = len(broken_consumers) == 0 and len(broken_dependencies) == 0 and len(new_cves_introduced) == 0

    return SimulationResult(
        package=package_name,
        from_version=current_version,
        to_version=target_version,
        is_safe=is_safe,
        broken_consumers=broken_consumers,
        broken_dependencies=broken_dependencies,
        new_transitive_deps=new_transitive_deps,
        new_cves_introduced=new_cves_introduced,
        cascading_chain=cascading_chain,
        notes=notes,
    )
