"""Google deps.dev API v3 provider."""

from typing import Any

import httpx

from knowyourdeps.cache import cache
from knowyourdeps.config import settings
from knowyourdeps.endpoints import (
    deps_dev_advisory_url,
    deps_dev_dependencies_url,
    deps_dev_package_url,
    deps_dev_version_url,
)
from knowyourdeps.models import Ecosystem


async def query_deps_dev_package(
    client: httpx.AsyncClient,
    package_name: str,
    ecosystem: Ecosystem,
) -> dict[str, Any] | None:
    """Fetch package overview (including all published versions) from deps.dev v3."""
    cache_key = f"depsdev:pkg:{ecosystem}:{package_name}"
    cached = cache.get(cache_key)
    if cached is not None:
        return cached

    sys_name = "NPM" if ecosystem == "npm" else "PYPI"
    url = deps_dev_package_url(sys_name, package_name)
    try:
        res = await client.get(url, headers={"User-Agent": settings.user_agent}, timeout=8.0)
        if res.status_code == 200:
            data = res.json()
            cache.set(cache_key, data, ttl_seconds=settings.cache_ttl_seconds)
            return data
    except Exception:
        pass
    return None


async def query_deps_dev_dependencies(
    client: httpx.AsyncClient,
    package_name: str,
    version: str,
    ecosystem: Ecosystem,
) -> dict[str, Any] | None:
    """Fetch resolved dependency graph for a package version from deps.dev v3."""
    cache_key = f"depsdev:deps:{ecosystem}:{package_name}:{version}"
    cached = cache.get(cache_key)
    if cached is not None:
        return cached

    sys_name = "NPM" if ecosystem == "npm" else "PYPI"
    url = deps_dev_dependencies_url(sys_name, package_name, version)
    try:
        res = await client.get(url, headers={"User-Agent": settings.user_agent}, timeout=8.0)
        if res.status_code == 200:
            data = res.json()
            cache.set(cache_key, data, ttl_seconds=settings.cache_ttl_seconds)
            return data
    except Exception:
        pass
    return None


async def query_deps_dev_version(
    client: httpx.AsyncClient,
    package_name: str,
    version: str,
    ecosystem: Ecosystem,
) -> dict[str, Any] | None:
    """Fetch version intelligence from deps.dev v3."""
    cache_key = f"depsdev:{ecosystem}:{package_name}:{version}"
    cached = cache.get(cache_key)
    if cached is not None:
        return cached

    sys_name = "NPM" if ecosystem == "npm" else "PYPI"
    url = deps_dev_version_url(sys_name, package_name, version)

    try:
        res = await client.get(url, headers={"User-Agent": settings.user_agent}, timeout=8.0)
        if res.status_code == 200:
            data = res.json()
            cache.set(cache_key, data, ttl_seconds=settings.cache_ttl_seconds)
            return data
    except Exception:
        pass

    return None


async def query_deps_dev_advisory(client: httpx.AsyncClient, advisory_id: str) -> dict[str, Any] | None:
    """Fetch advisory details from deps.dev."""
    cache_key = f"depsdev:adv:{advisory_id}"
    cached = cache.get(cache_key)
    if cached is not None:
        return cached

    url = deps_dev_advisory_url(advisory_id)
    try:
        res = await client.get(url, headers={"User-Agent": settings.user_agent}, timeout=8.0)
        if res.status_code == 200:
            data = res.json()
            cache.set(cache_key, data, ttl_seconds=1800)
            return data
    except Exception:
        pass

    return None
