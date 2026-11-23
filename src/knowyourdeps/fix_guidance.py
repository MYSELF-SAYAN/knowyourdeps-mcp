"""Remediation and fix guidance generator."""

import httpx

from knowyourdeps.endpoints import (
    github_advisory_web_url,
    nvd_cve_detail_web_url,
    osv_web_url,
)
from knowyourdeps.models import FixGuidance, FixGuidanceInput
from knowyourdeps.providers.osv import query_single_cve


async def generate_fix_guidance(
    client: httpx.AsyncClient,
    input_data: FixGuidanceInput,
) -> FixGuidance:
    """Generate concrete CLI upgrade commands and step-by-step remediation instructions."""
    rec = await query_single_cve(client, input_data.vulnerability_id)

    fixed_version = rec.fixed_version if rec else None
    pkg = input_data.package_name
    curr = input_data.current_version
    eco = input_data.ecosystem

    # Build upgrade command
    if eco == "npm":
        if fixed_version:
            cmd = f"npm install {pkg}@{fixed_version}"
        else:
            cmd = f"npm update {pkg}"
    else:
        if fixed_version:
            cmd = f"pip install --upgrade {pkg}>={fixed_version}"
        else:
            cmd = f"pip install --upgrade {pkg}"

    steps = [
        f"1. Run the remediation command: `{cmd}`",
        f"2. Re-run test suites to verify compatibility with version {fixed_version or 'latest'}.",
        f"3. Commit updated lockfile ({'package-lock.json' if eco == 'npm' else 'requirements.txt'}) to version control.",
    ]

    references: list[str] = []
    clean_id = input_data.vulnerability_id.upper()
    if clean_id.startswith("CVE-"):
        references.append(nvd_cve_detail_web_url(clean_id))
    if clean_id.startswith("GHSA-"):
        references.append(github_advisory_web_url(clean_id))
    references.append(osv_web_url(clean_id))

    return FixGuidance(
        vulnerability_id=input_data.vulnerability_id,
        package=pkg,
        current_version=curr,
        fixed_version=fixed_version,
        upgrade_command=cmd,
        breaking_changes=False,
        steps=steps,
        references=references,
    )
