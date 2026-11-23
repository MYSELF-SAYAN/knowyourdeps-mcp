"""NVD NIST 2.0 enrichment provider (CVSS vectors and CWE classifications)."""

from typing import Any

import httpx

from knowyourdeps.cache import cache
from knowyourdeps.config import settings
from knowyourdeps.endpoints import NVD_API_BASE_URL


async def enrich_cve_with_nvd(client: httpx.AsyncClient, cve_id: str) -> dict[str, Any] | None:
    """Fetch CVSS score and CWE classification from NVD NIST 2.0 API."""
    if not cve_id or not cve_id.startswith("CVE-"):
        return None

    clean_cve = cve_id.strip().upper()
    cache_key = f"nvd:{clean_cve}"
    cached = cache.get(cache_key)
    if cached is not None:
        return cached

    headers: dict[str, str] = {"User-Agent": settings.user_agent}
    if settings.nvd_api_key:
        headers["apiKey"] = settings.nvd_api_key

    try:
        res = await client.get(
            NVD_API_BASE_URL,
            params={"cveId": clean_cve},
            headers=headers,
            timeout=8.0,
        )
        if res.status_code != 200:
            return None

        data = res.json()
        vulns = data.get("vulnerabilities", [])
        if not vulns:
            return None

        cve_node = vulns[0].get("cve", {})
        metrics = cve_node.get("metrics", {})

        # Extract CVSS v3.1 / v3.0 score & vector
        score: float | None = None
        vector: str | None = None
        for metric_key in ("cvssMetricV31", "cvssMetricV30"):
            items = metrics.get(metric_key, [])
            if items:
                cvss_data = items[0].get("cvssData", {})
                score = cvss_data.get("baseScore")
                vector = cvss_data.get("vectorString")
                break

        # Extract CWE
        cwe_val: str | None = None
        for weakness in cve_node.get("weaknesses", []):
            for desc in weakness.get("description", []):
                val = desc.get("value")
                if val and val.startswith("CWE-") and val != "CWE-Other":
                    cwe_val = val
                    break
            if cwe_val:
                break

        result = {
            "cvss_score": score,
            "cvss_vector": vector,
            "cwe": cwe_val,
        }
        cache.set(cache_key, result, ttl_seconds=1800)
        return result
    except Exception:
        return None
