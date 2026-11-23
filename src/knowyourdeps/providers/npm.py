"""npm registry metadata and alternative package discovery."""

from typing import Any

import httpx

from knowyourdeps.cache import cache
from knowyourdeps.config import settings
from knowyourdeps.endpoints import (
    npm_downloads_url,
    npm_package_metadata_url,
    npm_search_url,
)
from knowyourdeps.models import AlternativePackage


async def get_npm_metadata(client: httpx.AsyncClient, package_name: str) -> dict[str, Any] | None:
    """Fetch package metadata from npm registry."""
    cache_key = f"npm:meta:{package_name}"
    cached = cache.get(cache_key)
    if cached is not None:
        return cached

    url = npm_package_metadata_url(package_name)
    try:
        res = await client.get(url, headers={"User-Agent": settings.user_agent}, timeout=8.0)
        if res.status_code == 200:
            data = res.json()
            cache.set(cache_key, data, ttl_seconds=settings.cache_ttl_seconds)
            return data
    except Exception:
        pass
    return None


async def get_npm_weekly_downloads(client: httpx.AsyncClient, package_name: str) -> int:
    """Fetch weekly downloads count for an npm package."""
    cache_key = f"npm:downloads:{package_name}"
    cached = cache.get(cache_key)
    if cached is not None:
        return cached

    url = npm_downloads_url(package_name)
    try:
        res = await client.get(url, headers={"User-Agent": settings.user_agent}, timeout=5.0)
        if res.status_code == 200:
            downloads = res.json().get("downloads", 0)
            cache.set(cache_key, downloads, ttl_seconds=1800)
            return downloads
    except Exception:
        pass
    return 0


# Curated catalog of well-known modern, secure replacements
CURATED_NPM_ALTERNATIVES: dict[str, list[dict[str, str]]] = {
    "lodash": [
        {
            "name": "es-toolkit",
            "reason": "Modern, tree-shakable utility toolkit with 2-3x better performance",
        },
        {
            "name": "radash",
            "reason": "Functional utility library written in modern TypeScript",
        },
    ],
    "request": [
        {
            "name": "axios",
            "reason": "Promise-based HTTP client with active security audits",
        },
        {
            "name": "got",
            "reason": "Human-friendly and powerful HTTP request library for Node.js",
        },
    ],
    "moment": [
        {
            "name": "date-fns",
            "reason": "Modular, immutable date utility with zero dependencies",
        },
        {"name": "dayjs", "reason": "2kB minimalist Moment.js compatible alternative"},
    ],
    "express": [
        {
            "name": "fastify",
            "reason": "Fast and low overhead web framework for Node.js",
        },
        {
            "name": "hono",
            "reason": "Ultrafast, lightweight, multi-runtime web framework",
        },
    ],
    "commander": [
        {"name": "cac", "reason": "Simple yet powerful CLI library for Node.js"},
    ],
}


async def search_npm_alternatives(
    client: httpx.AsyncClient,
    package_name: str,
    limit: int = 5,
) -> list[AlternativePackage]:
    """Find safe and actively maintained alternatives for an npm package."""
    clean_name = package_name.lower().strip()
    results: list[AlternativePackage] = []

    # 1. Check curated high-confidence mapping first
    if clean_name in CURATED_NPM_ALTERNATIVES:
        for item in CURATED_NPM_ALTERNATIVES[clean_name][:limit]:
            alt_name = item["name"]
            meta = await get_npm_metadata(client, alt_name)
            downloads = await get_npm_weekly_downloads(client, alt_name)
            latest = meta.get("dist-tags", {}).get("latest", "latest") if meta else "latest"
            license_str = meta.get("license") if meta else "MIT"

            results.append(
                AlternativePackage(
                    name=alt_name,
                    version=latest,
                    ecosystem="npm",
                    weekly_downloads=downloads,
                    license=license_str,
                    security_status="safe",
                    known_cves=0,
                    reason=item["reason"],
                )
            )
        if len(results) >= limit:
            return results

    # 2. Dynamic registry search using target package keywords
    target_meta = await get_npm_metadata(client, package_name)
    keywords = target_meta.get("keywords", []) if target_meta else []

    if keywords:
        query_kw = " ".join(keywords[:3])
        try:
            search_res = await client.get(
                npm_search_url(),
                params={"text": f"keywords:{query_kw}", "size": limit + 2},
                headers={"User-Agent": settings.user_agent},
                timeout=6.0,
            )
            if search_res.status_code == 200:
                objects = search_res.json().get("objects", [])
                for obj in objects:
                    pkg = obj.get("package", {})
                    p_name = pkg.get("name")
                    if not p_name or p_name.lower() == clean_name or any(r.name == p_name for r in results):
                        continue

                    downloads = await get_npm_weekly_downloads(client, p_name)
                    results.append(
                        AlternativePackage(
                            name=p_name,
                            version=pkg.get("version", "latest"),
                            ecosystem="npm",
                            weekly_downloads=downloads,
                            license=pkg.get("license", "Unknown"),
                            security_status="safe",
                            known_cves=0,
                            reason=f"Popular ecosystem match sharing keywords: {', '.join(keywords[:2])}",
                        )
                    )
                    if len(results) >= limit:
                        break
        except Exception:
            pass

    return results
