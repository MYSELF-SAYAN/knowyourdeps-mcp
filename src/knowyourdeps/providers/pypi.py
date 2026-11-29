"""PyPI metadata and alternative package discovery."""

from typing import Any

import httpx

from knowyourdeps.cache import cache
from knowyourdeps.config import settings
from knowyourdeps.endpoints import (
    pypi_package_json_url,
    pypi_version_json_url,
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


async def get_pypi_version_metadata(
    client: httpx.AsyncClient,
    package_name: str,
    version: str,
) -> dict[str, Any] | None:
    """Fetch release-specific JSON metadata from PyPI."""
    cache_key = f"pypi:ver:{package_name}:{version}"
    cached = cache.get(cache_key)
    if cached is not None:
        return cached

    url = pypi_version_json_url(package_name, version)
    try:
        res = await client.get(url, headers={"User-Agent": settings.user_agent}, timeout=8.0)
        if res.status_code == 200:
            data = res.json()
            cache.set(cache_key, data, ttl_seconds=settings.cache_ttl_seconds)
            return data
    except Exception:
        pass
    return None


async def get_pypi_versions(
    client: httpx.AsyncClient,
    package_name: str,
    *,
    include_yanked: bool = False,
) -> list[str]:
    """Return all published PyPI versions (excluding fully yanked releases unless requested)."""
    meta = await get_pypi_metadata(client, package_name)
    if isinstance(meta, dict):
        releases = meta.get("releases", {})
        if isinstance(releases, dict) and releases:
            versions: list[str] = []
            for ver, files in releases.items():
                if not isinstance(files, list) or not files:
                    continue
                if not include_yanked and all(bool(f.get("yanked", False)) for f in files if isinstance(f, dict)):
                    continue
                versions.append(str(ver))
            if versions:
                return versions

    from knowyourdeps.providers.deps_dev import query_deps_dev_package

    dd = await query_deps_dev_package(client, package_name, "pypi")
    if isinstance(dd, dict):
        return [
            str(v.get("versionKey", {}).get("version"))
            for v in dd.get("versions", [])
            if isinstance(v, dict) and v.get("versionKey", {}).get("version")
        ]
    return []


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
    "pycrypto": [
        {
            "name": "cryptography",
            "reason": "Industry-standard actively audited cryptographic primitives library",
        },
    ],
    "python-jose": [
        {
            "name": "pyjwt",
            "reason": "Actively maintained JWT library backed by cryptography",
        },
    ],
    "chardet": [
        {
            "name": "charset-normalizer",
            "reason": "MIT-licensed pure-Python character encoding detector with no LGPL constraints",
        },
    ],
    "nose": [
        {
            "name": "pytest",
            "reason": "Modern Python test framework supporting fixtures and async plugins",
        },
    ],
}

# Classifier/topic fallback mapping when a PyPI package isn't explicitly curated
_PYPI_CLASSIFIER_CANDIDATES: dict[str, list[tuple[str, str]]] = {
    "Topic :: Internet :: WWW/HTTP": [("httpx", "Modern sync/async HTTP client")],
    "Topic :: Software Development :: Testing": [("pytest", "Standard Python testing framework")],
    "Topic :: Security :: Cryptography": [("cryptography", "Actively maintained Python crypto standard")],
    "Internet :: WWW/HTTP :: WSGI": [("fastapi", "High-performance ASGI web API framework")],
}


def _extract_pypi_alt_details(meta: dict[str, Any] | None, version: str) -> tuple[str | None, dict[str, str] | None]:
    if not isinstance(meta, dict):
        return None, None
    releases = meta.get("releases", {})
    last_pub = None
    if isinstance(releases, dict):
        files = releases.get(version) or []
        if isinstance(files, list) and files:
            last_pub = files[0].get("upload_time_iso_8601")
    req_py = meta.get("info", {}).get("requires_python")
    engines = {"python": str(req_py)} if req_py else None
    return (str(last_pub) if last_pub else None), engines


async def _build_pypi_alt_entry(
    client: httpx.AsyncClient,
    alt_name: str,
    reason: str,
) -> AlternativePackage:
    meta = await get_pypi_metadata(client, alt_name)
    downloads = await get_pypi_recent_downloads(client, alt_name)
    info = meta.get("info", {}) if meta else {}
    version = str(info.get("version") or "latest")
    last_pub, engines = _extract_pypi_alt_details(meta, version)

    return AlternativePackage(
        name=alt_name,
        version=version,
        ecosystem="pypi",
        weekly_downloads=downloads,
        license=info.get("license") or "MIT",
        security_status="unknown" if version == "latest" else "safe",
        known_cves=0,
        reason=reason,
        last_published=last_pub,
        engines=engines,
    )


async def search_pypi_alternatives(
    client: httpx.AsyncClient,
    package_name: str,
    limit: int = 5,
) -> list[AlternativePackage]:
    """Find candidate alternatives for a PyPI package via curated map and trove classifier matching."""
    clean_name = package_name.lower().strip()
    results: list[AlternativePackage] = []
    seen: set[str] = {clean_name}

    if clean_name in CURATED_PYPI_ALTERNATIVES:
        for item in CURATED_PYPI_ALTERNATIVES[clean_name][:limit]:
            alt_name = item["name"]
            seen.add(alt_name.lower())
            results.append(await _build_pypi_alt_entry(client, alt_name, item["reason"]))
        if results:
            return results[:limit]

    # Classifier-based fallback when curated entries don't fill `limit`
    if len(results) < limit:
        target_meta = await get_pypi_metadata(client, package_name)
        classifiers = target_meta.get("info", {}).get("classifiers", []) if isinstance(target_meta, dict) else []
        for cls in classifiers:
            if len(results) >= limit:
                break
            for prefix, candidates in _PYPI_CLASSIFIER_CANDIDATES.items():
                if prefix in str(cls):
                    for cand_name, cand_reason in candidates:
                        if cand_name.lower() not in seen:
                            seen.add(cand_name.lower())
                            results.append(await _build_pypi_alt_entry(client, cand_name, cand_reason))
                            if len(results) >= limit:
                                break

    return results[:limit]
