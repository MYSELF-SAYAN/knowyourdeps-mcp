"""GitHub Security Advisories provider."""

import re
from typing import Any

import httpx

from knowyourdeps.cache import cache
from knowyourdeps.config import settings
from knowyourdeps.endpoints import (
    github_advisory_web_url,
    github_repo_advisories_url,
    nvd_cve_detail_web_url,
)
from knowyourdeps.models import SourceUrls, VulnerabilityRecord
from knowyourdeps.semver_utils import is_semver_in_range


def parse_github_repo_url(url: str | None) -> tuple[str, str] | None:
    """Extract (owner, repo) from a GitHub repository URL."""
    if not url:
        return None
    match = re.search(r"github\.com[/:]([^/]+)/([^/.]+)(?:\.git)?", url, re.IGNORECASE)
    if match:
        return match.group(1), match.group(2)
    return None


async def get_github_security_advisories(
    client: httpx.AsyncClient,
    owner: str,
    repo: str,
    package_name: str,
    target_version: str,
) -> list[VulnerabilityRecord]:
    """Fetch security advisories for a GitHub repository."""
    cache_key = f"gh:adv:{owner}:{repo}"
    cached = cache.get(cache_key)
    advisories_data: list[dict[str, Any]] = []

    if cached is not None:
        advisories_data = cached
    else:
        headers = {
            "User-Agent": settings.user_agent,
            "Accept": "application/vnd.github+json",
        }
        if settings.github_token:
            headers["Authorization"] = f"Bearer {settings.github_token}"

        try:
            url = github_repo_advisories_url(owner, repo)
            res = await client.get(url, headers=headers, timeout=8.0)
            if res.status_code == 200:
                data = res.json()
                if isinstance(data, list):
                    advisories_data = data
                    cache.set(cache_key, advisories_data, ttl_seconds=300)
        except Exception:
            pass

    records: list[VulnerabilityRecord] = []
    for adv in advisories_data:
        ghsa_id = adv.get("ghsa_id")
        cve_id = adv.get("cve_id")
        primary_id = ghsa_id or cve_id
        if not primary_id:
            continue

        aliases = [a for a in [ghsa_id, cve_id] if a]

        # Match package slice
        v_list = adv.get("vulnerabilities", [])
        matched_slice: dict[str, Any] | None = None
        for v_item in v_list:
            v_pkg = (v_item.get("package", {}).get("name") or "").lower()
            if v_pkg == package_name.lower() or not v_pkg:
                matched_slice = v_item
                break

        affected_range = (matched_slice or {}).get("vulnerable_version_range", "")
        fixed_ver = (matched_slice or {}).get("patched_versions") or (matched_slice or {}).get(
            "first_patched_version", {}
        ).get("identifier")

        effective_range = affected_range
        if (
            effective_range
            and "<" not in effective_range
            and "|" not in effective_range
            and isinstance(fixed_ver, str)
            and re.fullmatch(r"v?\d+(?:\.\d+)*[0-9A-Za-z._-]*", fixed_ver.strip())
        ):
            effective_range = f"{effective_range}, < {fixed_ver.strip()}"

        is_affected = is_semver_in_range(target_version, effective_range) if effective_range else False

        cwes = adv.get("cwe_ids") or [c.get("cwe_id") for c in adv.get("cwes", [])]
        cwe = cwes[0] if cwes else None

        records.append(
            VulnerabilityRecord(
                id=primary_id,
                aliases=aliases,
                cve_id=cve_id,
                ghsa_id=ghsa_id,
                severity=adv.get("severity", "MEDIUM").upper(),
                cwe=cwe,
                title=adv.get("summary") or f"GitHub Advisory {primary_id}",
                summary=adv.get("summary") or adv.get("description", "")[:250],
                details=adv.get("description"),
                affected_range=affected_range or "All prior versions",
                fixed_version=fixed_ver,
                published_at=adv.get("published_at") or "",
                affects_installed_version=is_affected,
                source_urls=SourceUrls(
                    github=adv.get("html_url") or (github_advisory_web_url(ghsa_id) if ghsa_id else None),
                    nvd=nvd_cve_detail_web_url(cve_id) if cve_id else None,
                ),
                component=package_name,
                component_type="direct",
            )
        )

    return records
