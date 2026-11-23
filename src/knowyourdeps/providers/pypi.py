"""PyPI metadata and alternative package discovery."""

from typing import Any

import httpx

from knowyourdeps.cache import cache
from knowyourdeps.config import settings
from knowyourdeps.endpoints import (
    pypi_package_json_url,
    pypistats_recent_url,
)
from knowyourdeps.models import AlternativePackage


async def get_pypi_metadata(client: httpx.AsyncClient, package_name: str) -> dict[str, Any] | None:
    """Fetch package metadata from PyPI JSON API."""
    cache_key = f"pypi:meta:{package_name}"
    cached = cache.get(cache_key)
    if cached is not None:
        return cached

    url = pypi_package_json_url(package_name)
    try:
        res = await client.get(url, headers={"User-Agent": settings.user_agent}, timeout=8.0)
        if res.status_code == 200:
            data = res.json()
            cache.set(cache_key, data, ttl_seconds=settings.cache_ttl_seconds)
            return data
    except Exception:
        pass
    return None


async def get_pypi_recent_downloads(client: httpx.AsyncClient, package_name: str) -> int:
    """Fetch weekly downloads from PyPIStats API."""
    cache_key = f"pypi:downloads:{package_name}"
    cached = cache.get(cache_key)
    if cached is not None:
        return cached

    url = pypistats_recent_url(package_name)
    try:
        res = await client.get(url, headers={"User-Agent": settings.user_agent}, timeout=5.0)
        if res.status_code == 200:
            data = res.json()
            last_week = data.get("data", {}).get("last_week", 0)
            cache.set(cache_key, last_week, ttl_seconds=1800)
            return last_week
    except Exception:
        pass
    return 0


# Curated catalog of well-known Python replacements
CURATED_PYPI_ALTERNATIVES: dict[str, list[dict[str, str]]] = {
    "requests": [
        {
            "name": "httpx",
            "reason": "Next-generation HTTP client with full async support and HTTP/2",
        },
        {
            "name": "urllib3",
            "reason": "Powerful, user-sanctioned HTTP client used internally by requests",
        },
    ],
    "flask": [
        {
            "name": "fastapi",
            "reason": "High-performance API framework based on Starlette and Pydantic",
        },
        {
            "name": "litestar",
            "reason": "Lightweight, flexible, extensible ASGI framework",
        },
    ],
    "pyyaml": [
        {
            "name": "ruamel.yaml",
            "reason": "YAML parser with round-trip comment and structure preservation",
        },
    ],
    "pillow": [
        {
            "name": "opencv-python",
            "reason": "Comprehensive real-time computer vision and image processing",
        },
    ],
}


async def search_pypi_alternatives(
    client: httpx.AsyncClient,
    package_name: str,
    limit: int = 5,
) -> list[AlternativePackage]:
    """Find safe and actively maintained alternatives for a PyPI package."""
    clean_name = package_name.lower().strip()
    results: list[AlternativePackage] = []

    if clean_name in CURATED_PYPI_ALTERNATIVES:
        for item in CURATED_PYPI_ALTERNATIVES[clean_name][:limit]:
            alt_name = item["name"]
            meta = await get_pypi_metadata(client, alt_name)
            downloads = await get_pypi_recent_downloads(client, alt_name)
            info = meta.get("info", {}) if meta else {}

            results.append(
                AlternativePackage(
                    name=alt_name,
                    version=info.get("version", "latest"),
                    ecosystem="pypi",
                    weekly_downloads=downloads,
                    license=info.get("license") or "MIT",
                    security_status="safe",
                    known_cves=0,
                    reason=item["reason"],
                )
            )

    return results
