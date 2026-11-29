"""npm registry metadata and alternative package discovery."""

from typing import Any

import httpx

from knowyourdeps.cache import cache
from knowyourdeps.config import settings
from knowyourdeps.endpoints import (
    npm_downloads_url,
    npm_package_metadata_url,
    npm_package_version_url,
    npm_search_url,
)
from knowyourdeps.models import AlternativePackage


async def get_npm_metadata(client: httpx.AsyncClient, package_name: str) -> dict[str, Any] | None:
    """Fetch full packument metadata from npm registry."""
    cache_key = f"npm:meta:{package_name}"
    cached = cache.get(cache_key)
    if cached is not None:
        return cached

    url = npm_package_metadata_url(package_name)
    try:
        res = await client.get(url, headers={"User-Agent": settings.user_agent}, timeout=10.0)
        if res.status_code == 200:
            data = res.json()
            cache.set(cache_key, data, ttl_seconds=settings.cache_ttl_seconds)
            return data
    except Exception:
        pass
    return None


async def get_npm_version_metadata(
    client: httpx.AsyncClient,
    package_name: str,
    version: str,
) -> dict[str, Any] | None:
    """Fetch metadata for one exact npm version, reusing full packument cache when available."""
    meta_cached = cache.get(f"npm:meta:{package_name}")
    if isinstance(meta_cached, dict):
        ver_map = meta_cached.get("versions", {})
        if isinstance(ver_map, dict) and isinstance(ver_map.get(version), dict):
            ver_entry = ver_map[version]
            if any(k in ver_entry for k in ("dist", "dependencies", "peerDependencies", "optionalDependencies")):
                return ver_entry

    cache_key = f"npm:ver:{package_name}:{version}"
    cached = cache.get(cache_key)
    if cached is not None:
        return cached

    url = npm_package_version_url(package_name, version)
    try:
        res = await client.get(url, headers={"User-Agent": settings.user_agent}, timeout=8.0)
        if res.status_code == 200:
            data = res.json()
            cache.set(cache_key, data, ttl_seconds=settings.cache_ttl_seconds)
            return data
    except Exception:
        pass
    return None


async def get_npm_versions(
    client: httpx.AsyncClient,
    package_name: str,
    *,
    include_deprecated: bool = False,
) -> list[str]:
    """Return all published npm versions for a package (excluding deprecated releases unless none else exist)."""
    meta = await get_npm_metadata(client, package_name)
    if isinstance(meta, dict):
        versions_obj = meta.get("versions", {})
        if isinstance(versions_obj, dict) and versions_obj:
            non_dep = [
                ver for ver, info in versions_obj.items() if isinstance(info, dict) and not info.get("deprecated")
            ]
            if non_dep and not include_deprecated:
                return non_dep
            return list(versions_obj.keys())

    # Fallback: deps.dev package overview
    from knowyourdeps.providers.deps_dev import query_deps_dev_package

    dd = await query_deps_dev_package(client, package_name, "npm")
    if isinstance(dd, dict):
        vers = [
            v.get("versionKey", {}).get("version")
            for v in dd.get("versions", [])
            if isinstance(v, dict) and v.get("versionKey", {}).get("version")
        ]
        return [str(v) for v in vers]
    return []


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
    "underscore": [
        {"name": "es-toolkit", "reason": "Modern TypeScript utility library with zero bloat"},
        {"name": "radash", "reason": "Zero-dependency typed functional utilities"},
    ],
    "request": [
        {
            "name": "undici",
            "reason": "Official Node.js high-performance HTTP/1.1 & HTTP/2 client",
        },
        {
            "name": "ky",
            "reason": "Tiny elegant Fetch wrapper built for browsers, Deno, and Node.js",
        },
    ],
    "node-fetch": [
        {"name": "undici", "reason": "High-performance standards-compliant Node.js Fetch runtime"},
        {"name": "ky", "reason": "Ergonomic Fetch client with retries and timeouts"},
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
        {
            "name": "koa",
            "reason": "Minimalist expressive HTTP middleware framework from Express creators",
        },
    ],
    "commander": [
        {"name": "cac", "reason": "Simple yet powerful CLI library for Node.js"},
        {"name": "citty", "reason": "Elegant modern CLI builder with TypeScript support"},
    ],
    "minimist": [
        {"name": "cac", "reason": "Zero-dependency argument parser and CLI framework"},
    ],
    "jsonwebtoken": [
        {"name": "jose", "reason": "Standards-compliant JWS/JWE/JWT implementation with WebCrypto support"},
        {"name": "@tsndr/cloudflare-worker-jwt", "reason": "Lightweight zero-dependency JWT signing and verification"},
    ],
    "marked": [
        {"name": "markdown-it", "reason": "Extensible CommonMark parser with active plugin ecosystem"},
        {"name": "remark", "reason": "AST-based markdown processor with strict sanitization plugins"},
    ],
}


def _extract_npm_alt_details(
    meta: dict[str, Any] | None, version: str
) -> tuple[str | None, str | None, dict[str, str] | None]:
    """Extract (license, last_published_iso, engines) from npm packument."""
    if not isinstance(meta, dict):
        return None, None, None
    license_raw = meta.get("license")
    license_str = license_raw.get("type") if isinstance(license_raw, dict) else license_raw
    time_map = meta.get("time") if isinstance(meta.get("time"), dict) else {}
    last_pub = time_map.get(version) or time_map.get("modified")
    ver_obj = meta.get("versions", {}).get(version, {}) if isinstance(meta.get("versions"), dict) else {}
    engines = ver_obj.get("engines") if isinstance(ver_obj.get("engines"), dict) else None
    clean_engines = {str(k): str(v) for k, v in engines.items()} if engines else None
    return (str(license_str) if license_str else None), (str(last_pub) if last_pub else None), clean_engines


async def search_npm_alternatives(
    client: httpx.AsyncClient,
    package_name: str,
    limit: int = 5,
) -> list[AlternativePackage]:
    """Find candidate alternatives for an npm package from curated mappings and npm registry search."""
    clean_name = package_name.lower().strip()
    results: list[AlternativePackage] = []

    # 1. Check curated high-confidence mapping first — return immediately to avoid unrelated keyword noise
    if clean_name in CURATED_NPM_ALTERNATIVES:
        for item in CURATED_NPM_ALTERNATIVES[clean_name][:limit]:
            alt_name = item["name"]
            meta = await get_npm_metadata(client, alt_name)
            downloads = await get_npm_weekly_downloads(client, alt_name)
            latest = meta.get("dist-tags", {}).get("latest", "latest") if meta else "latest"
            license_str, last_pub, engines = _extract_npm_alt_details(meta, latest)

            results.append(
                AlternativePackage(
                    name=alt_name,
                    version=latest,
                    ecosystem="npm",
                    weekly_downloads=downloads,
                    license=license_str or "MIT",
                    security_status="unknown" if latest == "latest" else "safe",
                    known_cves=0,
                    reason=item["reason"],
                    last_published=last_pub,
                    engines=engines,
                )
            )
        if results:
            return results[:limit]

    # 2. Dynamic registry search using target package keywords (filtered for domain relevance & adoption)
    target_meta = await get_npm_metadata(client, package_name)
    keywords = target_meta.get("keywords", []) if isinstance(target_meta, dict) else []
    target_kw_set = {str(k).lower() for k in keywords if k}
    query_terms: list[str] = [str(k) for k in keywords[:3] if k]
    if not query_terms and isinstance(target_meta, dict):
        desc = str(target_meta.get("description") or "")
        tokens = [w.strip(".,()[]:;") for w in desc.split() if len(w) >= 4]
        query_terms = tokens[:3]

    _NOISY_PREFIXES = ("@nestjs/", "eslint-plugin-", "eslint-config-", "@types/", "webpack-plugin-")
    if query_terms:
        search_param = f"keywords:{' '.join(query_terms)}" if keywords else " ".join(query_terms)
        try:
            search_res = await client.get(
                npm_search_url(),
                params={"text": search_param, "size": limit + 6},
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
                    if not clean_name.startswith(_NOISY_PREFIXES) and p_name.lower().startswith(_NOISY_PREFIXES):
                        continue
                    cand_kws = {str(k).lower() for k in (pkg.get("keywords") or []) if k}
                    if target_kw_set and cand_kws and len(target_kw_set & cand_kws) < 1:
                        continue

                    downloads = await get_npm_weekly_downloads(client, p_name)
                    if target_kw_set and downloads and downloads < 5000:
                        continue
                    meta = await get_npm_metadata(client, p_name)
                    ver = pkg.get("version", "latest")
                    lic, last_pub, engines = _extract_npm_alt_details(meta, ver)
                    results.append(
                        AlternativePackage(
                            name=p_name,
                            version=ver,
                            ecosystem="npm",
                            weekly_downloads=downloads,
                            license=lic or pkg.get("license", "Unknown"),
                            security_status="unknown",
                            known_cves=0,
                            reason=f"Ecosystem match sharing tags: {', '.join(query_terms[:3])}",
                            last_published=last_pub or pkg.get("date"),
                            engines=engines,
                        )
                    )
                    if len(results) >= limit:
                        break
        except Exception:
            pass

    return results[:limit]
