"""Alternative package suggester with real CVE verification and dependency compatibility checks."""

import httpx

from knowyourdeps.constraints import satisfies_constraint
from knowyourdeps.graph import (
    DependencyGraph,
    build_dependency_graph,
    fetch_version_dependencies,
)
from knowyourdeps.models import AlternativePackage, Ecosystem, SuggestAlternativesInput
from knowyourdeps.providers.npm import search_npm_alternatives
from knowyourdeps.providers.osv import batch_check_versions_for_cves
from knowyourdeps.providers.pypi import search_pypi_alternatives


async def search_alternatives_v2(
    client: httpx.AsyncClient,
    name: str,
    ecosystem: Ecosystem,
    *,
    graph: DependencyGraph | None = None,
    limit: int = 5,
) -> list[AlternativePackage]:
    """Suggest safer, modern alternatives verified against OSV CVEs and project compatibility."""
    if ecosystem == "npm":
        candidates = await search_npm_alternatives(client, name, limit=limit)
    else:
        candidates = await search_pypi_alternatives(client, name, limit=limit)

    if not candidates:
        return []

    enriched: list[AlternativePackage] = []
    for cand in candidates:
        # 1. Verify CVE status when resolved version is known
        if cand.version and cand.version != "latest":
            try:
                cve_map = await batch_check_versions_for_cves(client, cand.name, [cand.version], ecosystem)
                vulns = cve_map.get(cand.version, [])
                cand.known_cves = len(vulns)
                cand.security_status = "vulnerable" if vulns else "safe"
            except Exception:
                cand.security_status = "unknown"

        # 2. Check compatibility of candidate's dependencies against installed graph
        if graph is not None and cand.version and cand.version != "latest":
            try:
                deps = await fetch_version_dependencies(client, cand.name, cand.version, ecosystem)
                conflicts: list[str] = []
                for dep_name, dep_constraint, _ in deps:
                    installed = graph.get_node(dep_name, ecosystem)
                    if (
                        installed
                        and installed.installed_version
                        and installed.installed_version != "latest"
                        and not satisfies_constraint(installed.installed_version, dep_constraint, ecosystem)
                    ):
                        conflicts.append(
                            f"Requires {dep_name} {dep_constraint} (installed {installed.installed_version})"
                        )
                if conflicts:
                    cand.compatible_with_project = False
                    cand.incompatibility_reason = "; ".join(conflicts)
            except Exception:
                pass

        enriched.append(cand)

    # Sort best first: compatible with project -> 0 CVEs -> known safe -> weekly downloads desc
    enriched.sort(
        key=lambda c: (
            0 if c.compatible_with_project else 1,
            0 if c.known_cves == 0 else 1,
            0 if c.security_status == "safe" else (1 if c.security_status == "unknown" else 2),
            -c.weekly_downloads,
        )
    )
    return enriched[:limit]


async def get_alternatives(
    client: httpx.AsyncClient,
    input_data: SuggestAlternativesInput,
) -> list[AlternativePackage]:
    """Suggest safer, modern drop-in alternatives for a target package."""
    graph: DependencyGraph | None = None
    if input_data.installed_packages:
        graph = await build_dependency_graph(
            packages=input_data.installed_packages,
            client=client,
            populate_from_registry=False,
        )
    return await search_alternatives_v2(
        client,
        input_data.name,
        input_data.ecosystem,
        graph=graph,
        limit=input_data.limit,
    )
