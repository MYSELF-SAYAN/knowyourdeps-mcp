"""Shared HTTP client utility with connection pooling and lifecycle management."""

import httpx

from knowyourdeps.config import settings

_client: httpx.AsyncClient | None = None


def get_http_client() -> httpx.AsyncClient:
    """Retrieve or create the shared httpx.AsyncClient."""
    global _client
    if _client is None or _client.is_closed:
        _client = httpx.AsyncClient(
            timeout=httpx.Timeout(20.0, connect=8.0),
            limits=httpx.Limits(max_connections=30, max_keepalive_connections=15),
            headers={"User-Agent": settings.user_agent},
            follow_redirects=True,
        )
    return _client


async def close_http_client() -> None:
    """Close the shared client connection pool."""
    global _client
    if _client is not None and not _client.is_closed:
        await _client.aclose()
        _client = None
