"""OSV.dev v1 vulnerability provider."""

from typing import Any

import httpx

from knowyourdeps.cache import cache
from knowyourdeps.config import settings
from knowyourdeps.endpoints import (
    OSV_QUERY_ENDPOINT,
    OSV_QUERYBATCH_ENDPOINT,
    github_advisory_web_url,
    nvd_cve_detail_web_url,
    osv_vuln_url,
    osv_web_url,
)
from knowyourdeps.models import (
    Ecosystem,
    SeverityLevel,
    SourceUrls,
    VulnerabilityRecord,
)
from knowyourdeps.semver_utils import (
    is_version_in_affected_range,
    parse_affected_range,
    parse_fixed_version,
)


def map_osv_severity(sev_str: str | None = None, score: float | None = None) -> SeverityLevel:
    """Map string or CVSS score into standard SeverityLevel."""
    if sev_str:
        s = sev_str.upper()
        if "CRITICAL" in s:
            return "CRITICAL"
        if "HIGH" in s:
            return "HIGH"
        if "MODERATE" in s or "MEDIUM" in s:
            return "MEDIUM"
        if "LOW" in s:
            return "LOW"

    if score is not None and score > 0:
        if score >= 9.0:
            return "CRITICAL"
        if score >= 7.0:
            return "HIGH"
        if score >= 4.0:
            return "MEDIUM"
        return "LOW"

    return "MEDIUM"


def extract_cve_and_ghsa(primary_id: str, aliases: list[str]) -> tuple[str | None, str | None]:
    """Identify primary CVE and GHSA IDs from identifier and aliases."""
    cve_id = primary_id if primary_id.startswith("CVE-") else None
    ghsa_id = primary_id if primary_id.startswith("GHSA-") else None

    for a in aliases:
        if not cve_id and a.startswith("CVE-"):
            cve_id = a
        if not ghsa_id and a.startswith("GHSA-"):
            ghsa_id = a

    return cve_id, ghsa_id


async def query_osv_vulnerabilities(
    client: httpx.AsyncClient,
    package_name: str,
    version: str,
    ecosystem: Ecosystem,
) -> list[VulnerabilityRecord]:
    """Query OSV.dev for vulnerabilities affecting a package and version."""
    cache_key = f"osv:{ecosystem}:{package_name}:{version}"
    cached = cache.get(cache_key)
    if cached is not None:
        return cached

    osv_sys = "npm" if ecosystem == "npm" else "PyPI"
    active_ids: set[str] = set()
    raw_vulns: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    # 1. Query version-specific active vulnerabilities
    try:
        body_ver: dict[str, Any] = {"package": {"name": package_name, "ecosystem": osv_sys}}
        if version and version != "latest":
            body_ver["version"] = version

        res_ver = await client.post(
            OSV_QUERY_ENDPOINT,
            json=body_ver,
            headers={"User-Agent": settings.user_agent},
            timeout=10.0,
        )
        if res_ver.status_code == 200:
            data = res_ver.json()
            for v in data.get("vulns", []):
                vid = v.get("id")
                if vid:
                    active_ids.add(vid)
    except Exception:
        pass  # Best effort; fall back to all-versions query

    # 2. Query all vulnerabilities for this package (historical & full records)
    try:
        res_all = await client.post(
            OSV_QUERY_ENDPOINT,
            json={"package": {"name": package_name, "ecosystem": osv_sys}},
            headers={"User-Agent": settings.user_agent},
            timeout=10.0,
        )
        if res_all.status_code == 200:
            data = res_all.json()
            for v in data.get("vulns", []):
                vid = v.get("id")
                if vid and vid not in seen_ids:
                    seen_ids.add(vid)
                    raw_vulns.append(v)
    except Exception:
        pass

    # 3. Transform raw OSV records into typed VulnerabilityRecord
    records: list[VulnerabilityRecord] = []
    for v in raw_vulns:
        primary_id = v.get("id", "UNKNOWN")
        aliases = [str(a) for a in v.get("aliases", []) if a]
        cve_id, ghsa_id = extract_cve_and_ghsa(primary_id, aliases)

        affected = v.get("affected", [])
        affected_range = parse_affected_range(affected)
        fixed_ver = parse_fixed_version(affected)

        # Check if currently audited version is affected
        is_affected = (
            primary_id in active_ids
            or any(a in active_ids for a in aliases)
            or is_version_in_affected_range(version, affected)
        )

        db_spec = v.get("database_specific", {})
        raw_sev = db_spec.get("severity") if isinstance(db_spec, dict) else None
        cwe_list = db_spec.get("cwe_ids", []) if isinstance(db_spec, dict) else []
        cwe = cwe_list[0] if cwe_list else None

        records.append(
            VulnerabilityRecord(
                id=primary_id,
                aliases=aliases,
                cve_id=cve_id,
                ghsa_id=ghsa_id,
                severity=map_osv_severity(raw_sev),
                cwe=cwe,
                title=v.get("summary") or f"Security Vulnerability {primary_id}",
                summary=v.get("summary") or v.get("details", "")[:250],
                details=v.get("details"),
                affected_range=affected_range,
                fixed_version=fixed_ver,
                published_at=v.get("published") or v.get("modified") or "",
                affects_installed_version=is_affected,
                source_urls=SourceUrls(
                    osv=osv_web_url(primary_id),
                    nvd=nvd_cve_detail_web_url(cve_id) if cve_id else None,
                    github=github_advisory_web_url(ghsa_id) if ghsa_id else None,
                ),
                component=package_name,
                component_type="direct",
            )
        )

    cache.set(cache_key, records, ttl_seconds=settings.cache_ttl_seconds)
    return records


async def query_single_cve(client: httpx.AsyncClient, cve_id: str) -> VulnerabilityRecord | None:
    """Query OSV for a single specific CVE/GHSA record."""
    clean_id = cve_id.strip().upper()
    cache_key = f"osv:single:{clean_id}"
    cached = cache.get(cache_key)
    if cached is not None:
        return cached

    try:
        url = osv_vuln_url(clean_id)
        res = await client.get(url, headers={"User-Agent": settings.user_agent}, timeout=8.0)
        if res.status_code != 200:
            return None

        v = res.json()
        primary_id = v.get("id") or clean_id
        aliases = [str(a) for a in v.get("aliases", []) if a]
        resolved_cve, resolved_ghsa = extract_cve_and_ghsa(primary_id, aliases)
        affected = v.get("affected", [])

        record = VulnerabilityRecord(
            id=primary_id,
            aliases=aliases,
            cve_id=resolved_cve,
            ghsa_id=resolved_ghsa,
            severity=map_osv_severity(v.get("database_specific", {}).get("severity")),
            title=v.get("summary") or f"Security Record {primary_id}",
            summary=v.get("summary") or v.get("details", "")[:250],
            details=v.get("details"),
            affected_range=parse_affected_range(affected),
            fixed_version=parse_fixed_version(affected),
            published_at=v.get("published") or v.get("modified") or "",
            affects_installed_version=True,
            source_urls=SourceUrls(
                osv=osv_web_url(primary_id),
                nvd=nvd_cve_detail_web_url(resolved_cve) if resolved_cve else None,
                github=github_advisory_web_url(resolved_ghsa) if resolved_ghsa else None,
            ),
        )
        cache.set(cache_key, record, ttl_seconds=1800)
        return record
    except Exception:
        return None


async def batch_check_versions_for_cves(
    client: httpx.AsyncClient,
    package_name: str,
    versions: list[str],
    ecosystem: Ecosystem,
    batch_size: int = 500,
) -> dict[str, list[str]]:
    """Batch-check multiple versions of a package against OSV for known vulnerabilities.

    Returns {version: [advisory_id, ...]} containing only affected versions (empty dict if all safe).
    """
    unique_versions = list(dict.fromkeys(v for v in versions if v and v != "latest"))
    if not unique_versions:
        return {}

    osv_sys = "npm" if ecosystem == "npm" else "PyPI"
    affected_map: dict[str, list[str]] = {}
    uncached: list[str] = []

    for ver in unique_versions:
        cached = cache.get(f"osv:ver_cves:{ecosystem}:{package_name}:{ver}")
        if cached is not None:
            if cached:
                affected_map[ver] = cached
        else:
            uncached.append(ver)

    if not uncached:
        return affected_map

    batch_succeeded = True
    for i in range(0, len(uncached), batch_size):
        chunk = uncached[i : i + batch_size]
        queries = [{"package": {"name": package_name, "ecosystem": osv_sys}, "version": ver} for ver in chunk]
        try:
            res = await client.post(
                OSV_QUERYBATCH_ENDPOINT,
                json={"queries": queries},
                headers={"User-Agent": settings.user_agent},
                timeout=15.0,
            )
            if res.status_code != 200:
                batch_succeeded = False
                break
            results = res.json().get("results", [])
            if len(results) != len(chunk):
                batch_succeeded = False
                break
            for ver, entry in zip(chunk, results):
                vuln_ids = [str(v["id"]) for v in entry.get("vulns", []) if isinstance(v, dict) and v.get("id")]
                cache.set(
                    f"osv:ver_cves:{ecosystem}:{package_name}:{ver}", vuln_ids, ttl_seconds=settings.cache_ttl_seconds
                )
                if vuln_ids:
                    affected_map[ver] = vuln_ids
        except Exception:
            batch_succeeded = False
            break

    if not batch_succeeded:
        # Fallback: single all-versions OSV /query + local affected range evaluation
        try:
            res_all = await client.post(
                OSV_QUERY_ENDPOINT,
                json={"package": {"name": package_name, "ecosystem": osv_sys}},
                headers={"User-Agent": settings.user_agent},
                timeout=12.0,
            )
            if res_all.status_code == 200:
                raw_vulns = res_all.json().get("vulns", [])
                for ver in uncached:
                    if cache.get(f"osv:ver_cves:{ecosystem}:{package_name}:{ver}") is not None:
                        continue
                    hits: list[str] = []
                    for v in raw_vulns:
                        vid = v.get("id")
                        if vid and is_version_in_affected_range(ver, v.get("affected", [])):
                            hits.append(str(vid))
                    cache.set(
                        f"osv:ver_cves:{ecosystem}:{package_name}:{ver}",
                        hits,
                        ttl_seconds=settings.cache_ttl_seconds,
                    )
                    if hits:
                        affected_map[ver] = hits
        except Exception:
            pass

    return affected_map
