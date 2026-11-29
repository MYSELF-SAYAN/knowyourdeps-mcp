"""Dependency origin analysis: distinguishes direct manifest packages from transitive child chains (npm & PyPI)."""

import httpx

from knowyourdeps.graph import (
    ROOT_NODE,
    DependencyGraph,
    build_dependency_graph,
    canonical_pkg_key,
)
from knowyourdeps.models import (
    DependencyOriginsInput,
    DependencyOriginsResult,
    PackageOriginInfo,
    PackageTarget,
)


def origin_key(name: str, ecosystem: str) -> str:
    """Return canonical `<ecosystem>:<name>` lookup key so npm and PyPI packages never collide."""
    return f"{ecosystem}:{canonical_pkg_key(name, ecosystem)}"  # type: ignore[arg-type]


def origins_lookup(origins: DependencyOriginsResult | None) -> dict[str, PackageOriginInfo]:
    """Index `PackageOriginInfo` entries by `<ecosystem>:<canonical_name>` key."""
    if not origins:
        return {}
    return {origin_key(o.package, o.ecosystem): o for o in origins.origins}


def _compute_dependency_group(
    is_direct: bool,
    is_dev: bool,
) -> str:
    if is_direct:
        return "dev" if is_dev else "direct"
    return "transitive-dev" if is_dev else "transitive-dependency"


async def analyze_dependency_origins(
    input_data: DependencyOriginsInput,
    client: httpx.AsyncClient | None = None,
) -> DependencyOriginsResult:
    """Trace packages back to root manifest declarations and build direct-parent chains across npm & PyPI."""
    targets: list[PackageTarget] = []
    if input_data.scan_result:
        targets = [
            PackageTarget(name=p.name, version=p.version, ecosystem=p.ecosystem, group=p.group)
            for p in input_data.scan_result.packages
        ]

    populate = client is not None and (input_data.lockfile_content is not None or input_data.manifest_content is not None)
    graph: DependencyGraph = await build_dependency_graph(
        packages=targets or None,
        lockfile_content=input_data.lockfile_content,
        manifest_content=input_data.manifest_content,
        client=client if populate else None,
        populate_from_registry=populate,
    )

    warnings: list[str] = []
    has_root_info = bool(graph.root_edges) or any(node.edges_in for node in graph.nodes.values())
    if not has_root_info and graph.nodes:
        warnings.append(
            "No manifest root declarations or lockfile dependency edges were found; "
            "all listed packages are treated as top-level dependencies."
        )

    items_to_inspect: list[tuple[str, str, str, str, bool | None, list[str]]] = []
    if input_data.scan_result:
        for p in input_data.scan_result.packages:
            if input_data.vulnerable_only and p.status != "vulnerable":
                continue
            items_to_inspect.append((p.name, p.version, p.ecosystem, p.group, p.is_direct, list(p.parent_packages)))
    else:
        for _key, node in sorted(graph.nodes.items()):
            items_to_inspect.append((node.name, node.installed_version, node.ecosystem, node.group, None, []))

    origins: list[PackageOriginInfo] = []
    direct_count = 0
    transitive_count = 0

    for pkg_name, pkg_ver, eco, group_str, hint_is_direct, hint_parents in items_to_inspect:
        is_direct, direct_parents, chains = graph.parent_chains_of(pkg_name, eco)  # type: ignore[arg-type]
        node = graph.get_node(pkg_name, eco)  # type: ignore[arg-type]

        # Respect pre-annotated scan hints when graph carries no edge metadata
        if not has_root_info and hint_is_direct is not None:
            is_direct = hint_is_direct
            if not direct_parents and hint_parents:
                direct_parents = list(hint_parents)
                chains = [f"{parent} -> {pkg_name}@{pkg_ver}" for parent in hint_parents[:3]]

        effective_group = node.group if node else group_str
        is_dev = "dev" in (effective_group or "").lower()
        # Also check root edge dep_type if directly attached to ROOT_NODE
        if node and is_direct:
            root_types = [
                e.dep_type
                for e in node.edges_in
                if e.consumer == ROOT_NODE
            ]
            if root_types and all("dev" in rt.lower() for rt in root_types):
                is_dev = True

        dep_group = _compute_dependency_group(is_direct, is_dev)
        if is_direct:
            direct_count += 1
        else:
            transitive_count += 1

        origins.append(
            PackageOriginInfo(
                package=pkg_name,
                version=pkg_ver or (node.installed_version if node else ""),
                ecosystem=eco,  # type: ignore[arg-type]
                is_direct=is_direct,
                is_dev=is_dev,
                dependency_group=dep_group,  # type: ignore[arg-type]
                direct_parents=direct_parents,
                dependency_chains=chains,
                resolved_via_parent=(not is_direct) and bool(direct_parents),
            )
        )

    return DependencyOriginsResult(
        total_analyzed=len(origins),
        direct_count=direct_count,
        transitive_count=transitive_count,
        origins=origins,
        warnings=warnings,
    )
