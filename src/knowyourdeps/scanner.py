"""Core scanner orchestration: multi-source querying, NVD enrichment, transitive discovery, and deduplication."""

import asyncio
import logging
import re
from datetime import UTC, datetime

import httpx
from packaging.requirements import Requirement

from knowyourdeps.config import settings
from knowyourdeps.dedup import deduplicate_advisories
from knowyourdeps.models import (
    PackageScanResult,
    PackageTarget,
    ScanInput,
    ScanResult,
    VulnerabilityRecord,
)
from knowyourdeps.providers.deps_dev import query_deps_dev_version
from knowyourdeps.providers.github import (
    get_github_security_advisories,
    parse_github_repo_url,
)
from knowyourdeps.providers.npm import get_npm_metadata
from knowyourdeps.providers.nvd import enrich_cve_with_nvd
from knowyourdeps.providers.osv import query_osv_vulnerabilities
from knowyourdeps.providers.pypi import get_pypi_metadata, get_pypi_version_metadata

logger = logging.getLogger(__name__)


def _extract_version_from_spec(spec_text: str) -> str:
    """Extract a concrete version floor from a specifier expression, defaulting to 'latest'."""
    match = re.search(r"(\d+(?:\.\d+)+[0-9A-Za-z.-]*)", spec_text or "")
    return match.group(1) if match else "latest"


async def resolve_transitive_dependencies(
    client: httpx.AsyncClient,
    packages: list[PackageTarget],
) -> list[PackageTarget]:
    """Discover direct supply chain dependencies of target packages (requires_dist for Python, dependencies for npm)."""
    additional: list[PackageTarget] = []
    seen = {(p.ecosystem, p.name.lower()) for p in packages}

    for pkg in packages:
        try:
            if pkg.ecosystem == "pypi":
                meta = None
                if pkg.version and pkg.version != "latest":
                    meta = await get_pypi_version_metadata(client, pkg.name, pkg.version)
                if meta is None:
                    meta = await get_pypi_metadata(client, pkg.name)
                if meta:
                    requires = meta.get("info", {}).get("requires_dist") or []
                    for req_str in requires:
                        try:
                            clean_req = Requirement(req_str)
                            # Skip optional extra-only dependencies (e.g. "; extra == 'dev'")
                            if clean_req.marker and "extra" in str(clean_req.marker):
                                continue
                            dep_name = clean_req.name
                            key = ("pypi", dep_name.lower())
                            if key not in seen:
                                seen.add(key)
                                resolved_ver = _extract_version_from_spec(str(clean_req.specifier))
                                additional.append(
                                    PackageTarget(
                                        name=dep_name,
                                        version=resolved_ver,
                                        ecosystem="pypi",
                                        group="transitive-dependency",
                                    )
                                )
                        except Exception as e:
                            logger.debug("Failed to parse requirement %s: %s", req_str, e)
                            continue
            elif pkg.ecosystem == "npm":
                meta = await get_npm_metadata(client, pkg.name)
                if meta:
                    versions_map = meta.get("versions", {})
                    latest_ver = meta.get("dist-tags", {}).get("latest")
                    target_key = (
                        pkg.version
                        if (pkg.version and pkg.version != "latest" and pkg.version in versions_map)
                        else latest_ver
                    )
                    ver_data = versions_map.get(target_key, {}) if target_key else {}
                    deps = ver_data.get("dependencies", {})
                    for dep_name, dep_constraint in deps.items():
                        key = ("npm", dep_name.lower())
                        if key not in seen:
                            seen.add(key)
                            resolved_ver = _extract_version_from_spec(str(dep_constraint))
                            additional.append(
                                PackageTarget(
                                    name=dep_name,
                                    version=resolved_ver,
                                    ecosystem="npm",
                                    group="transitive-dependency",
                                )
                            )
        except Exception as e:
            logger.debug("Failed to fetch metadata for %s: %s", pkg.name, e)
            continue

    return additional


async def scan_single_package(
    client: httpx.AsyncClient,
    pkg: PackageTarget,
    semaphore: asyncio.Semaphore,
) -> PackageScanResult:
    """Audit a single package target across OSV, deps.dev, NVD, and GitHub."""
    async with semaphore:
        raw_records: list[VulnerabilityRecord] = []

        # 1. Primary lookup: OSV.dev
        try:
            osv_vulns = await query_osv_vulnerabilities(client, pkg.name, pkg.version, pkg.ecosystem)
            raw_records.extend(osv_vulns)
        except Exception:
            pass

        # 2. Check deps.dev v3 version record for additional advisories
        try:
            deps_dev_data = await query_deps_dev_version(client, pkg.name, pkg.version, pkg.ecosystem)
            if deps_dev_data:
                advisories = deps_dev_data.get("advisories", [])
                for adv_item in advisories:
                    adv_key = adv_item.get("advisoryKey", {}).get("id")
                    if adv_key and not any(r.id == adv_key or adv_key in r.aliases for r in raw_records):
                        raw_records.append(
                            VulnerabilityRecord(
                                id=adv_key,
                                aliases=[a for a in adv_item.get("aliases", []) if a],
                                title=f"deps.dev Security Advisory {adv_key}",
                                summary=adv_item.get("title") or "Recorded in Google deps.dev intelligence database.",
                                severity="MEDIUM",
                                affected_range="Affects selected release",
                                fixed_version=None,
                                published_at="",
                                affects_installed_version=True,
                                component=pkg.name,
                            )
                        )
        except Exception:
            pass

        # 3. Check GitHub Security Advisories if repository URL is discoverable
        try:
            repo_url: str | None = None
            if pkg.ecosystem == "npm":
                npm_data = await get_npm_metadata(client, pkg.name)
                if npm_data:
                    repo_node = npm_data.get("repository")
                    if isinstance(repo_node, str):
                        repo_url = repo_node
                    elif isinstance(repo_node, dict):
                        repo_url = repo_node.get("url")
            else:
                pypi_data = await get_pypi_metadata(client, pkg.name)
                if pypi_data:
                    urls = pypi_data.get("info", {}).get("project_urls") or {}
                    for u in urls.values():
                        if u and "github.com" in u:
                            repo_url = u
                            break

            parsed_gh = parse_github_repo_url(repo_url)
            if parsed_gh:
                owner, repo = parsed_gh
                gh_vulns = await get_github_security_advisories(client, owner, repo, pkg.name, pkg.version)
                raw_records.extend(gh_vulns)
        except Exception:
            pass

        # 4. Deduplicate all records found
        consolidated = deduplicate_advisories(raw_records)

        # 5. NVD enrichment for CVE-bearing advisories (top 5 to respect rate limits)
        for adv in consolidated[:5]:
            target_cve = adv.cve_id or next((a for a in adv.aliases if a.startswith("CVE-")), None)
            if target_cve and (not adv.cvss_score or not adv.cwe):
                nvd_info = await enrich_cve_with_nvd(client, target_cve)
                if nvd_info:
                    if not adv.cvss_score and nvd_info.get("cvss_score"):
                        adv.cvss_score = nvd_info["cvss_score"]
                    if not adv.cvss_vector and nvd_info.get("cvss_vector"):
                        adv.cvss_vector = nvd_info["cvss_vector"]
                    if not adv.cwe and nvd_info.get("cwe"):
                        adv.cwe = nvd_info["cwe"]

        active_affecting = [r for r in consolidated if r.affects_installed_version]
        status = "vulnerable" if len(active_affecting) > 0 else "safe"

        return PackageScanResult(
            name=pkg.name,
            version=pkg.version,
            ecosystem=pkg.ecosystem,
            group=pkg.group,
            status=status,
            vulnerabilities=consolidated,
        )


async def execute_scan(client: httpx.AsyncClient, scan_input: ScanInput) -> ScanResult:
    """Execute complete parallel scan across all package targets including transitive dependencies if requested."""
    semaphore = asyncio.Semaphore(settings.max_concurrent_requests)

    packages_to_scan = list(scan_input.packages)
    if scan_input.include_transitive:
        transitive_targets = await resolve_transitive_dependencies(client, scan_input.packages)
        packages_to_scan.extend(transitive_targets)

    tasks = [scan_single_package(client, pkg, semaphore) for pkg in packages_to_scan]
    results = await asyncio.gather(*tasks)

    # Filter by severity if requested
    severity_order = {
        "CRITICAL": 4,
        "HIGH": 3,
        "MEDIUM": 2,
        "LOW": 1,
        "UNKNOWN": 0,
    }
    threshold_val = severity_order.get(scan_input.severity_threshold, 0)

    total_vulns = 0
    crit = 0
    high = 0
    med = 0
    low = 0
    clean_pkgs: list[str] = []
    vuln_pkgs: list[str] = []

    filtered_results: list[PackageScanResult] = []
    for r in results:
        active_vulns = [
            v
            for v in r.vulnerabilities
            if v.affects_installed_version and severity_order.get(v.severity, 0) >= threshold_val
        ]
        total_vulns += len(active_vulns)
        for v in active_vulns:
            if v.severity == "CRITICAL":
                crit += 1
            elif v.severity == "HIGH":
                high += 1
            elif v.severity == "MEDIUM":
                med += 1
            elif v.severity == "LOW":
                low += 1

        if len(active_vulns) > 0:
            vuln_pkgs.append(r.name)
            filtered_results.append(
                PackageScanResult(
                    name=r.name,
                    version=r.version,
                    ecosystem=r.ecosystem,
                    group=r.group,
                    status="vulnerable",
                    vulnerabilities=active_vulns,
                )
            )
        else:
            clean_pkgs.append(r.name)
            filtered_results.append(
                PackageScanResult(
                    name=r.name,
                    version=r.version,
                    ecosystem=r.ecosystem,
                    group=r.group,
                    status="safe",
                    vulnerabilities=[],
                )
            )

    return ScanResult(
        scan_timestamp=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        total_packages_scanned=len(packages_to_scan),
        total_vulnerabilities=total_vulns,
        critical_count=crit,
        high_count=high,
        medium_count=med,
        low_count=low,
        sources_queried=[
            "OSV.dev v1",
            "Google deps.dev v3",
            "NVD NIST 2.0",
            "GitHub Security Advisories",
        ],
        packages=filtered_results,
        clean_packages=clean_pkgs,
        vulnerable_packages=vuln_pkgs,
    )
