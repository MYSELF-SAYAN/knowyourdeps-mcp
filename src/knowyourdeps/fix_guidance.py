"""Remediation and graph-aware fix guidance generator."""

import httpx

from knowyourdeps.endpoints import (
    github_advisory_web_url,
    nvd_cve_detail_web_url,
    osv_web_url,
)
from knowyourdeps.graph import build_dependency_graph
from knowyourdeps.models import FixGuidance, FixGuidanceInput
from knowyourdeps.providers.osv import query_single_cve
from knowyourdeps.resolver import find_best_safe_version
from knowyourdeps.simulator import simulate_upgrade


async def generate_fix_guidance(
    client: httpx.AsyncClient,
    input_data: FixGuidanceInput,
) -> FixGuidance:
    """Generate CVE-verified, dependency-aware CLI upgrade commands and remediation instructions."""
    rec = await query_single_cve(client, input_data.vulnerability_id) if input_data.vulnerability_id else None

    pkg = input_data.package_name
    curr = input_data.current_version
    eco = input_data.ecosystem

    graph = None
    if input_data.installed_packages:
        graph = await build_dependency_graph(
            packages=input_data.installed_packages,
            client=client,
            populate_from_registry=True,
        )

    safe_res = await find_best_safe_version(
        client,
        pkg,
        curr,
        eco,
        graph=graph,
        prefer="lowest",
    )

    fixed_version = safe_res.best_safe_version or (rec.fixed_version if rec else None)
    breaking_changes = safe_res.breaking_changes
    compat_notes: list[str] = list(safe_res.notes)

    if fixed_version and graph is not None:
        sim = await simulate_upgrade(client, pkg, curr, fixed_version, eco, graph)
        if not sim.is_safe:
            breaking_changes = True
            for bc in sim.broken_consumers:
                compat_notes.append(f"Consumer constraint broken: {bc.required_by} requires {pkg} {bc.constraint}")
            for bd in sim.broken_dependencies:
                compat_notes.append(
                    f"Downstream upgrade needed: {pkg}@{fixed_version} requires {bd.package} {bd.constraint} "
                    f"(installed {bd.current_version})"
                )
            for cve in sim.new_cves_introduced:
                compat_notes.append(f"Warning: target introduces {cve}")

    if eco == "npm":
        cmd = f"npm install {pkg}@{fixed_version}" if fixed_version else f"npm update {pkg}"
    else:
        cmd = f"pip install --upgrade {pkg}=={fixed_version}" if fixed_version else f"pip install --upgrade {pkg}"

    steps = [
        f"1. Run the remediation command: `{cmd}`",
        f"2. Re-run test suites to verify compatibility with version {fixed_version or 'latest'}.",
        f"3. Commit updated lockfile ({'package-lock.json' if eco == 'npm' else 'requirements.txt'}) to version control.",
    ]
    if compat_notes:
        steps.append(f"4. Review dependency compatibility notes: {'; '.join(compat_notes[:3])}")

    references: list[str] = []
    clean_id = input_data.vulnerability_id.upper()
    if clean_id.startswith("CVE-"):
        references.append(nvd_cve_detail_web_url(clean_id))
    if clean_id.startswith("GHSA-"):
        references.append(github_advisory_web_url(clean_id))
    if clean_id:
        references.append(osv_web_url(clean_id))

    return FixGuidance(
        vulnerability_id=input_data.vulnerability_id,
        package=pkg,
        current_version=curr,
        fixed_version=fixed_version,
        upgrade_command=cmd,
        breaking_changes=breaking_changes,
        steps=steps,
        references=references,
        compatibility_notes=compat_notes,
    )
