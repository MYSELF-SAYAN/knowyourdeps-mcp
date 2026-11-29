"""In-memory directed dependency graph builder for conflict analysis and co-solving."""

import asyncio
import re
from dataclasses import dataclass, field
from typing import Any

import httpx

from knowyourdeps.config import settings
from knowyourdeps.constraints import highest_satisfying, parse_pep508_dependency
from knowyourdeps.models import Ecosystem, PackageTarget, ParseManifestInput
from knowyourdeps.parsers.common import normalize_npm_spec, resolve_json_object, resolve_text_content
from knowyourdeps.parsers.extra import parse_manifest
from knowyourdeps.providers.deps_dev import query_deps_dev_dependencies
from knowyourdeps.providers.npm import get_npm_version_metadata, get_npm_versions
from knowyourdeps.providers.pypi import get_pypi_version_metadata, get_pypi_versions

ROOT_NODE = "__root__"


def canonical_pkg_key(name: str, ecosystem: Ecosystem) -> str:
    """Canonicalize package name for graph indexing (PEP 503 for PyPI, lowercase for npm)."""
    clean = name.strip().lower()
    if ecosystem == "pypi":
        return re.sub(r"[-_.]+", "-", clean)
    return clean


@dataclass
class DepEdge:
    """Directed edge: `consumer` requires `dependency` within `constraint`."""

    consumer: str
    dependency: str
    constraint: str
    dep_type: str  # "dependencies" | "devDependencies" | "peerDependencies" | "optionalDependencies"
    ecosystem: Ecosystem


@dataclass
class DepNode:
    """Installed package node with outgoing dependency edges and incoming consumer edges."""

    name: str
    installed_version: str
    ecosystem: Ecosystem
    group: str = "dependencies"
    extras: list[str] = field(default_factory=list)
    edges_out: list[DepEdge] = field(default_factory=list)
    edges_in: list[DepEdge] = field(default_factory=list)
    registry_populated: bool = False


class DependencyGraph:
    """In-memory directed dependency graph of installed packages and consumer constraints."""

    def __init__(self) -> None:
        self.nodes: dict[str, DepNode] = {}
        self.root_edges: list[DepEdge] = []
        # Optional telemetry for private nested node_modules copies (parent_name, child_name, version, constraint)
        self.nested_copies: list[tuple[str, str, str, str]] = []

    def add_node(
        self,
        name: str,
        version: str,
        ecosystem: Ecosystem,
        group: str = "dependencies",
        extras: list[str] | None = None,
    ) -> DepNode:
        """Register or update a package node in the graph."""
        key = canonical_pkg_key(name, ecosystem)
        existing = self.nodes.get(key)
        if existing:
            if version and version != "latest":
                existing.installed_version = version
            if extras:
                merged = sorted(set(existing.extras) | set(extras))
                existing.extras = merged
            return existing

        node = DepNode(
            name=name,
            installed_version=version,
            ecosystem=ecosystem,
            group=group,
            extras=list(extras or []),
        )
        # Re-link any pre-existing edges targeting this newly instantiated node
        for e in self.root_edges:
            if canonical_pkg_key(e.dependency, e.ecosystem) == key and e not in node.edges_in:
                node.edges_in.append(e)
        for other in self.nodes.values():
            for e in other.edges_out:
                if canonical_pkg_key(e.dependency, e.ecosystem) == key and e not in node.edges_in:
                    node.edges_in.append(e)
        self.nodes[key] = node
        return node

    def get_node(self, name: str, ecosystem: Ecosystem | None = None) -> DepNode | None:
        """Look up a package node by canonical or lowercase name."""
        if ecosystem is not None:
            return self.nodes.get(canonical_pkg_key(name, ecosystem))
        clean = name.strip().lower()
        return self.nodes.get(clean) or self.nodes.get(re.sub(r"[-_.]+", "-", clean))

    def add_edge(
        self,
        consumer: str,
        dependency: str,
        constraint: str,
        dep_type: str,
        ecosystem: Ecosystem,
    ) -> DepEdge:
        """Add a directed constraint edge (avoiding duplicate identical edges)."""
        dep_key = canonical_pkg_key(dependency, ecosystem)
        if consumer == ROOT_NODE:
            for existing in self.root_edges:
                if canonical_pkg_key(existing.dependency, ecosystem) == dep_key and existing.constraint == constraint:
                    return existing
            edge = DepEdge(
                consumer=ROOT_NODE,
                dependency=dependency,
                constraint=constraint or "*",
                dep_type=dep_type,
                ecosystem=ecosystem,
            )
            self.root_edges.append(edge)
            if dep_key in self.nodes:
                self.nodes[dep_key].edges_in.append(edge)
            return edge

        cons_key = canonical_pkg_key(consumer, ecosystem)
        cons_node = self.nodes.get(cons_key)
        dep_node = self.nodes.get(dep_key)

        if cons_node:
            for existing in cons_node.edges_out:
                if (
                    canonical_pkg_key(existing.dependency, ecosystem) == dep_key
                    and existing.constraint == constraint
                    and existing.dep_type == dep_type
                ):
                    return existing

        edge = DepEdge(
            consumer=cons_node.name if cons_node else consumer,
            dependency=dep_node.name if dep_node else dependency,
            constraint=constraint or "*",
            dep_type=dep_type,
            ecosystem=ecosystem,
        )
        if cons_node:
            cons_node.edges_out.append(edge)
        if dep_node:
            dep_node.edges_in.append(edge)
        return edge

    def consumers_of(
        self, pkg_name: str, ecosystem: Ecosystem | None = None, *, include_root: bool = True
    ) -> list[DepEdge]:
        """Return all incoming constraint edges pointing at `pkg_name`."""
        node = self.get_node(pkg_name, ecosystem)
        if node:
            edges = list(node.edges_in)
            if not include_root:
                return [e for e in edges if e.consumer != ROOT_NODE]
            return edges

        target_key = canonical_pkg_key(pkg_name, ecosystem) if ecosystem else pkg_name.strip().lower()
        found: list[DepEdge] = []
        if include_root:
            for e in self.root_edges:
                if canonical_pkg_key(e.dependency, e.ecosystem) == target_key:
                    found.append(e)
        for n in self.nodes.values():
            for e in n.edges_out:
                if canonical_pkg_key(e.dependency, e.ecosystem) == target_key:
                    found.append(e)
        return found

    def dependencies_of(self, pkg_name: str, ecosystem: Ecosystem | None = None) -> list[DepEdge]:
        """Return all outgoing dependency edges declared by `pkg_name`."""
        node = self.get_node(pkg_name, ecosystem)
        return list(node.edges_out) if node else []

    def update_node_version(
        self,
        pkg_name: str,
        ecosystem: Ecosystem,
        new_version: str,
        new_deps: list[tuple[str, str, str]],
    ) -> None:
        """Mutate `pkg_name` to `new_version` and replace its outgoing edges cleanly."""
        key = canonical_pkg_key(pkg_name, ecosystem)
        node = self.nodes.get(key)
        if not node:
            node = self.add_node(pkg_name, new_version, ecosystem)

        # Detach old outgoing edges from target nodes' edges_in
        for old_edge in list(node.edges_out):
            target_node = self.get_node(old_edge.dependency, ecosystem)
            if target_node:
                target_node.edges_in = [e for e in target_node.edges_in if e is not old_edge]
        node.edges_out.clear()
        node.installed_version = new_version
        node.registry_populated = True

        for dep_name, constraint, dep_type in new_deps:
            self.add_edge(node.name, dep_name, constraint, dep_type, ecosystem)

    def clone(self) -> "DependencyGraph":
        """Create a deep structural copy for speculative resolution."""
        copy_graph = DependencyGraph()
        for node in self.nodes.values():
            cloned = copy_graph.add_node(
                node.name,
                node.installed_version,
                node.ecosystem,
                group=node.group,
                extras=list(node.extras),
            )
            cloned.registry_populated = node.registry_populated

        for edge in self.root_edges:
            copy_graph.add_edge(ROOT_NODE, edge.dependency, edge.constraint, edge.dep_type, edge.ecosystem)
        for node in self.nodes.values():
            for edge in node.edges_out:
                copy_graph.add_edge(edge.consumer, edge.dependency, edge.constraint, edge.dep_type, edge.ecosystem)
        return copy_graph

    def topological_order(self, subset: set[str] | None = None) -> list[str]:
        """Return canonical node keys in leaf-first topological order (dependencies before consumers).

        Breaks cycles deterministically using a three-color DFS post-order traversal.
        """
        target_keys = set(subset) if subset is not None else set(self.nodes.keys())
        unvisited, visiting, visited = 0, 1, 2
        state: dict[str, int] = {}
        order: list[str] = []

        def _dfs(key: str) -> None:
            st = state.get(key, unvisited)
            if st != unvisited:
                return
            state[key] = visiting
            node = self.nodes.get(key)
            if node:
                for edge in node.edges_out:
                    dep_key = canonical_pkg_key(edge.dependency, edge.ecosystem)
                    if dep_key in self.nodes and (subset is None or dep_key in target_keys):
                        _dfs(dep_key)
            state[key] = visited
            order.append(key)

        for k in sorted(target_keys):
            _dfs(k)

        return order

    def direct_keys(self) -> set[str]:
        """Return canonical keys of packages directly declared by the project root (or orphan roots)."""
        if self.root_edges:
            return {canonical_pkg_key(e.dependency, e.ecosystem) for e in self.root_edges}
        # Fallback when constructed purely from graph nodes without __root__ edges:
        # nodes with zero incoming non-root consumer edges act as top-level roots.
        return {
            key
            for key, node in self.nodes.items()
            if not any(e.consumer != ROOT_NODE for e in node.edges_in)
        }

    def is_direct_dependency(self, pkg_name: str, ecosystem: Ecosystem | None = None) -> bool:
        """Return True if `pkg_name` is a direct dependency (via __root__ edge or top-level fallback)."""
        key = canonical_pkg_key(pkg_name, ecosystem) if ecosystem else pkg_name.strip().lower()
        if self.root_edges:
            return any(canonical_pkg_key(e.dependency, e.ecosystem) == key for e in self.root_edges)
        node = self.get_node(pkg_name, ecosystem)
        if not node:
            return False
        return not any(e.consumer != ROOT_NODE for e in node.edges_in)

    def parent_chains_of(
        self,
        pkg_name: str,
        ecosystem: Ecosystem | None = None,
        *,
        max_chains: int = 5,
        max_depth: int = 8,
    ) -> tuple[bool, list[str], list[str]]:
        """Trace `pkg_name` back to direct dependencies.

        Returns `(is_direct, sorted_direct_parents, formatted_chains)` where each chain looks like
        `express@4.18.2 -> body-parser@1.20.1 -> qs@6.11.0`.
        """
        node = self.get_node(pkg_name, ecosystem)
        if not node:
            return False, [], []

        eco = node.ecosystem
        is_direct = self.is_direct_dependency(node.name, eco)
        direct_root_set = self.direct_keys()

        def _fmt(n_key: str) -> str:
            n = self.nodes.get(n_key)
            if not n:
                return n_key
            return f"{n.name}@{n.installed_version}" if n.installed_version else n.name

        start_key = canonical_pkg_key(node.name, eco)
        direct_parents: set[str] = set()
        chains: list[str] = []

        # Walk backward along consumer edges (child -> parent -> ... -> direct root)
        queue: list[tuple[str, list[str]]] = [(start_key, [start_key])]
        visited_states: set[tuple[str, str]] = set()

        while queue and len(chains) < max_chains * 3:
            curr_key, path = queue.pop(0)
            if len(path) > max_depth:
                continue
            curr_node = self.nodes.get(curr_key)
            if not curr_node:
                continue

            consumers = [e for e in curr_node.edges_in if e.consumer != ROOT_NODE]
            if curr_key != start_key and curr_key in direct_root_set:
                direct_parents.add(curr_node.name)
                chain_str = " -> ".join(_fmt(k) for k in reversed(path))
                if chain_str not in chains:
                    chains.append(chain_str)
                # Continue only if another non-root consumer also wraps it? Prefer stopping at direct parent cleanly.
                continue

            if not consumers and curr_key != start_key:
                direct_parents.add(curr_node.name)
                chain_str = " -> ".join(_fmt(k) for k in reversed(path))
                if chain_str not in chains:
                    chains.append(chain_str)
                continue

            for edge in consumers:
                cons_key = canonical_pkg_key(edge.consumer, edge.ecosystem)
                if cons_key in path:
                    continue
                sig = (cons_key, curr_key)
                if sig in visited_states:
                    continue
                visited_states.add(sig)
                queue.append((cons_key, [*path, cons_key]))

        # Fallback: direct incoming consumers when no root edges reached
        if not is_direct and not direct_parents:
            for edge in node.edges_in:
                if edge.consumer != ROOT_NODE:
                    direct_parents.add(edge.consumer)
                    cons_key = canonical_pkg_key(edge.consumer, edge.ecosystem)
                    chains.append(f"{_fmt(cons_key)} -> {_fmt(start_key)}")

        return is_direct, sorted(direct_parents), chains[:max_chains]

    def subgraph_affected_by(
        self, pkg_name: str, ecosystem: Ecosystem | None = None, *, max_depth: int = 20
    ) -> set[str]:
        """Return canonical keys of all upstream consumers transitively affected by changing `pkg_name`."""
        visited: set[str] = set()
        frontier = [canonical_pkg_key(pkg_name, ecosystem) if ecosystem else pkg_name.strip().lower()]
        depth = 0
        while frontier and depth < max_depth:
            next_frontier: list[str] = []
            for key in frontier:
                node = self.nodes.get(key)
                if not node:
                    continue
                for edge in node.edges_in:
                    if edge.consumer == ROOT_NODE:
                        continue
                    ckey = canonical_pkg_key(edge.consumer, edge.ecosystem)
                    if ckey not in visited:
                        visited.add(ckey)
                        next_frontier.append(ckey)
            frontier = next_frontier
            depth += 1
        return visited


# ---------------------------------------------------------------------------
# Metadata & Lockfile Edge Extractors
# ---------------------------------------------------------------------------
def _extract_npm_edges_from_info(
    info: dict[str, Any],
    *,
    include_optional_peers: bool = False,
) -> list[tuple[str, str, str]]:
    """Extract (dependency_name, constraint, dep_type) triples from an npm package metadata dict."""
    edges: list[tuple[str, str, str]] = []
    peer_meta = info.get("peerDependenciesMeta") or {}

    for dep_type in ("dependencies", "peerDependencies"):
        dep_map = info.get(dep_type)
        if not isinstance(dep_map, dict):
            continue
        for raw_name, raw_spec in dep_map.items():
            if not isinstance(raw_spec, str):
                continue
            actual_type = dep_type
            if dep_type == "peerDependencies" and isinstance(peer_meta, dict):
                meta_entry = peer_meta.get(raw_name)
                if isinstance(meta_entry, dict) and meta_entry.get("optional") is True:
                    if not include_optional_peers:
                        continue
                    actual_type = "optionalPeerDependencies"
            resolved_name, clean_spec, _, warning = normalize_npm_spec(raw_name, raw_spec)
            if warning:
                continue
            edges.append((resolved_name, clean_spec, actual_type))
    return edges


async def resolve_best_matching_version(
    client: httpx.AsyncClient,
    pkg_name: str,
    constraints: list[str],
    ecosystem: Ecosystem,
) -> str | None:
    """Resolve the highest published stable release matching all `constraints` from registry metadata."""
    try:
        versions = (
            await get_npm_versions(client, pkg_name)
            if ecosystem == "npm"
            else await get_pypi_versions(client, pkg_name)
        )
    except Exception:
        versions = []
    if not versions:
        return None
    return highest_satisfying(versions, constraints or ["*"], ecosystem)


async def fetch_version_dependencies(
    client: httpx.AsyncClient,
    pkg_name: str,
    version: str,
    ecosystem: Ecosystem,
    *,
    extras: list[str] | None = None,
    marker_env: dict[str, str] | None = None,
    include_optional_peers: bool = False,
) -> list[tuple[str, str, str]]:
    """Fetch outgoing dependency constraints for a specific package@version from registries or deps.dev."""
    if not version or version == "latest":
        return []

    if ecosystem == "npm":
        ver_meta = await get_npm_version_metadata(client, pkg_name, version)
        if isinstance(ver_meta, dict):
            return _extract_npm_edges_from_info(ver_meta, include_optional_peers=include_optional_peers)
    else:
        ver_meta = await get_pypi_version_metadata(client, pkg_name, version)
        if isinstance(ver_meta, dict):
            requires = ver_meta.get("info", {}).get("requires_dist") or []
            active_extras = set(extras or [])
            edges: list[tuple[str, str, str]] = []
            for req_str in requires:
                if not isinstance(req_str, str):
                    continue
                parsed = parse_pep508_dependency(req_str, active_extras=active_extras, marker_env=marker_env)
                if parsed:
                    dep_name, spec, is_opt = parsed
                    edges.append((dep_name, spec, "optionalDependencies" if is_opt else "dependencies"))
            return edges

    # Fallback: deps.dev v3 resolved dependency graph (direct edges from node 0)
    dd = await query_deps_dev_dependencies(client, pkg_name, version, ecosystem)
    if isinstance(dd, dict):
        nodes = dd.get("nodes", [])
        edges_raw = dd.get("edges", [])
        if isinstance(nodes, list) and isinstance(edges_raw, list):
            dd_edges: list[tuple[str, str, str]] = []
            for edge in edges_raw:
                if not isinstance(edge, dict) or edge.get("fromNode") != 0:
                    continue
                to_idx = edge.get("toNode")
                if not isinstance(to_idx, int) or to_idx >= len(nodes):
                    continue
                target_ver_key = nodes[to_idx].get("versionKey", {})
                dep_name = target_ver_key.get("name")
                req_spec = edge.get("requirement") or target_ver_key.get("version") or "*"
                if dep_name:
                    dd_edges.append((str(dep_name), str(req_spec), "dependencies"))
            return dd_edges

    return []


def _has_nested_npm_copy(packages_map: dict[str, Any], consumer_path: str, dep_name: str) -> bool:
    """Return True if `consumer_path` or a sub-ancestor provides a private nested node_modules copy of `dep_name`."""
    prefix = consumer_path
    while "node_modules/" in prefix:
        nested_candidate = f"{prefix}/node_modules/{dep_name}"
        if nested_candidate in packages_map:
            return True
        idx = prefix.rfind("/node_modules/")
        if idx < 0:
            break
        prefix = prefix[:idx]
    return False


def _ingest_package_lock_edges(graph: DependencyGraph, lock_data: dict[str, Any]) -> None:
    """Populate nodes and edges directly from parsed package-lock.json data, isolating nested copies."""
    packages_map = lock_data.get("packages")
    if isinstance(packages_map, dict):
        root_info = packages_map.get("")
        if isinstance(root_info, dict):
            for dep_type in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
                dep_map = root_info.get(dep_type)
                if isinstance(dep_map, dict):
                    for raw_name, raw_spec in dep_map.items():
                        if isinstance(raw_spec, str):
                            rname, rspec, _, warn = normalize_npm_spec(raw_name, raw_spec)
                            if not warn:
                                graph.add_edge(ROOT_NODE, rname, rspec, dep_type, "npm")

        # Process top-level hoisted entries (depth == 1) before private nested copies (depth > 1)
        ordered_entries: list[tuple[int, str, dict[str, Any]]] = []
        for path_key, info in packages_map.items():
            if not path_key or not isinstance(info, dict):
                continue
            parts = path_key.split("node_modules/")
            if len(parts) < 2:
                continue
            ordered_entries.append((len(parts) - 1, path_key, info))
        ordered_entries.sort(key=lambda item: item[0])

        for depth, path_key, info in ordered_entries:
            parts = path_key.split("node_modules/")
            version = info.get("version")
            if not isinstance(version, str) or not version:
                continue
            raw_name = info.get("name")
            pkg_name = raw_name if isinstance(raw_name, str) and raw_name.strip() else parts[-1]
            is_dev = bool(info.get("dev", False) or info.get("devOptional", False))
            key = canonical_pkg_key(pkg_name, "npm")

            # Do not overwrite hoisted node versions or inject private nested constraints onto hoisted siblings;
            # record private nested copy telemetry separately for full visual graphs.
            if depth > 1 and key in graph.nodes:
                parent_path = path_key.rsplit("/node_modules/", 1)[0]
                parent_info = packages_map.get(parent_path, {}) if isinstance(parent_path, str) else {}
                parent_raw = parent_info.get("name") if isinstance(parent_info, dict) else None
                parent_name = (
                    parent_raw
                    if isinstance(parent_raw, str) and parent_raw.strip()
                    else parent_path.split("node_modules/")[-1]
                )
                graph.nested_copies.append((parent_name, pkg_name, version, version))
                continue

            node = graph.add_node(pkg_name, version, "npm", group="devDependencies" if is_dev else "dependencies")
            for dep_name, constraint, dep_type in _extract_npm_edges_from_info(info):
                if _has_nested_npm_copy(packages_map, path_key, dep_name):
                    nested_info = packages_map.get(f"{path_key}/node_modules/{dep_name}")
                    if isinstance(nested_info, dict) and isinstance(nested_info.get("version"), str):
                        graph.nested_copies.append(
                            (node.name, dep_name, nested_info["version"], constraint)
                        )
                    continue
                graph.add_edge(node.name, dep_name, constraint, dep_type, "npm")
            if info.get("dependencies") is not None or info.get("peerDependencies") is not None:
                node.registry_populated = True

    elif isinstance(lock_data.get("dependencies"), dict):

        def _walk(deps: dict[str, Any], consumer_name: str) -> None:
            for pkg_name, info in deps.items():
                if not isinstance(info, dict):
                    continue
                ver = info.get("version")
                if isinstance(ver, str) and ver:
                    is_dev = bool(info.get("dev", False))
                    group = "devDependencies" if is_dev else "dependencies"
                    node = graph.add_node(pkg_name, ver, "npm", group=group)
                    if consumer_name == ROOT_NODE:
                        graph.add_edge(ROOT_NODE, pkg_name, ver, group, "npm")
                    reqs = info.get("requires")
                    if isinstance(reqs, dict):
                        for req_name, req_spec in reqs.items():
                            if isinstance(req_spec, str):
                                graph.add_edge(node.name, req_name, req_spec, "dependencies", "npm")
                        node.registry_populated = True
                    nested = info.get("dependencies")
                    if isinstance(nested, dict):
                        _walk(nested, node.name)

        _walk(lock_data["dependencies"], ROOT_NODE)


def _ingest_toml_lockfile_edges(graph: DependencyGraph, raw_text: str) -> None:
    """Populate PyPI directed edges from uv.lock or poetry.lock [[package]] tables."""
    try:
        import tomllib

        data = tomllib.loads(raw_text)
    except Exception:
        return

    packages = data.get("package", [])
    if not isinstance(packages, list):
        return

    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        name = pkg.get("name")
        if not isinstance(name, str) or not name.strip():
            continue
        source = pkg.get("source")
        is_root_workspace = isinstance(source, dict) and ("virtual" in source or "editable" in source)
        consumer = ROOT_NODE if is_root_workspace else name

        deps = pkg.get("dependencies")
        if isinstance(deps, list):
            for item in deps:
                if isinstance(item, dict) and isinstance(item.get("name"), str):
                    dep_name = item["name"]
                    spec = str(item.get("specifier") or "*")
                    graph.add_edge(consumer, dep_name, spec, "dependencies", "pypi")
        elif isinstance(deps, dict):
            for dep_name, raw_spec in deps.items():
                if isinstance(dep_name, str):
                    spec = str(raw_spec.get("version", "*")) if isinstance(raw_spec, dict) else str(raw_spec or "*")
                    graph.add_edge(consumer, dep_name, spec, "dependencies", "pypi")

        if not is_root_workspace:
            node = graph.get_node(name, "pypi")
            if node and deps is not None:
                node.registry_populated = True


def _fallback_version_floor(spec_text: str) -> str:
    match = re.search(r"(\d+(?:\.\d+)+[0-9A-Za-z.-]*)", spec_text or "")
    return match.group(1) if match else "latest"


async def populate_graph_from_registry(
    client: httpx.AsyncClient,
    graph: DependencyGraph,
    *,
    only_missing: bool = True,
    recursive: bool = False,
    max_depth: int = 5,
    max_nodes: int = 120,
    marker_env: dict[str, str] | None = None,
    include_optional_peers: bool = False,
) -> None:
    """Populate outgoing dependency constraint edges for nodes in `graph` concurrently.

    When `recursive=True`, performs bounded BFS expansion (`A -> B -> C -> D`) instantiating unseen
    transitive nodes up to `max_depth` / `max_nodes` using registry highest-satisfying version resolution.
    """
    semaphore = asyncio.Semaphore(settings.max_concurrent_requests)

    async def _fill(node: DepNode) -> list[tuple[str, str, str]]:
        if only_missing and (node.registry_populated or node.edges_out):
            return []
        async with semaphore:
            deps = await fetch_version_dependencies(
                client,
                node.name,
                node.installed_version,
                node.ecosystem,
                extras=node.extras,
                marker_env=marker_env,
                include_optional_peers=include_optional_peers,
            )
            for dep_name, constraint, dep_type in deps:
                graph.add_edge(node.name, dep_name, constraint, dep_type, node.ecosystem)
            node.registry_populated = True
            return deps

    frontier: list[DepNode] = list(graph.nodes.values())
    depth = 0
    while frontier:
        batch_results = await asyncio.gather(*(_fill(n) for n in frontier))
        if not recursive or depth >= max_depth or len(graph.nodes) >= max_nodes:
            break

        next_frontier_keys: list[tuple[str, Ecosystem]] = []
        seen_batch: set[str] = set()
        for src_node, deps in zip(frontier, batch_results, strict=False):
            for dep_name, constraint, dep_type in deps:
                if dep_type == "optionalPeerDependencies":
                    continue
                dep_key = canonical_pkg_key(dep_name, src_node.ecosystem)
                if dep_key in graph.nodes or dep_key in seen_batch:
                    continue
                if len(graph.nodes) + len(seen_batch) >= max_nodes:
                    break
                seen_batch.add(dep_key)
                next_frontier_keys.append((dep_name, src_node.ecosystem))

        if not next_frontier_keys:
            break

        async def _instantiate(d_name: str, eco: Ecosystem) -> DepNode | None:
            async with semaphore:
                incoming_specs = [e.constraint for e in graph.consumers_of(d_name, eco, include_root=False)]
                resolved_ver = await resolve_best_matching_version(client, d_name, incoming_specs, eco)
                if not resolved_ver and incoming_specs:
                    resolved_ver = _fallback_version_floor(incoming_specs[0])
                if not resolved_ver:
                    resolved_ver = "latest"
                return graph.add_node(d_name, resolved_ver, eco, group="transitive-dependency")

        created = await asyncio.gather(*(_instantiate(dn, eco) for dn, eco in next_frontier_keys))
        frontier = [c for c in created if c is not None and not c.registry_populated]
        depth += 1


async def build_dependency_graph(
    *,
    packages: list[PackageTarget] | None = None,
    lockfile_content: str | dict[str, Any] | list[str] | None = None,
    manifest_content: str | dict[str, Any] | list[str] | None = None,
    client: httpx.AsyncClient | None = None,
    populate_from_registry: bool = True,
    recursive: bool = False,
    max_depth: int = 5,
    marker_env: dict[str, str] | None = None,
) -> DependencyGraph:
    """Construct a DependencyGraph from targets, lockfiles, manifests, and registry metadata."""
    graph = DependencyGraph()

    if packages:
        for pkg in packages:
            graph.add_node(pkg.name, pkg.version, pkg.ecosystem, group=pkg.group)

    if lockfile_content is not None:
        # Check if JSON package-lock for full edge preservation
        if isinstance(lockfile_content, dict):
            parsed_lock = parse_manifest(ParseManifestInput(content=lockfile_content))
            for d in parsed_lock.dependencies:
                if d.pinned_version:
                    graph.add_node(d.name, d.pinned_version, d.ecosystem, group=d.group, extras=d.extras)
            _ingest_package_lock_edges(graph, lockfile_content)
        else:
            raw_text = resolve_text_content(lockfile_content, None)
            if raw_text.lstrip().startswith("{"):
                lock_obj = resolve_json_object(raw_text, None, "lockfile")
                if lock_obj:
                    parsed_lock = parse_manifest(ParseManifestInput(content=lock_obj))
                    for d in parsed_lock.dependencies:
                        if d.pinned_version:
                            graph.add_node(d.name, d.pinned_version, d.ecosystem, group=d.group, extras=d.extras)
                    _ingest_package_lock_edges(graph, lock_obj)
            elif raw_text.strip():
                parsed_lock = parse_manifest(ParseManifestInput(content=raw_text))
                for d in parsed_lock.dependencies:
                    if d.pinned_version:
                        graph.add_node(d.name, d.pinned_version, d.ecosystem, group=d.group, extras=d.extras)
                if "[[package]]" in raw_text:
                    _ingest_toml_lockfile_edges(graph, raw_text)

    if manifest_content is not None:
        parsed_manifest = parse_manifest(ParseManifestInput(content=manifest_content))
        for d in parsed_manifest.dependencies:
            graph.add_edge(ROOT_NODE, d.name, d.constraint, d.group, d.ecosystem)
            if canonical_pkg_key(d.name, d.ecosystem) not in graph.nodes and d.pinned_version:
                graph.add_node(d.name, d.pinned_version, d.ecosystem, group=d.group, extras=d.extras)
            elif canonical_pkg_key(d.name, d.ecosystem) in graph.nodes and d.extras:
                graph.add_node(d.name, "", d.ecosystem, group=d.group, extras=d.extras)

    if client is not None and populate_from_registry and graph.nodes:
        await populate_graph_from_registry(
            client,
            graph,
            only_missing=True,
            recursive=recursive,
            max_depth=max_depth,
            marker_env=marker_env,
        )

    return graph
