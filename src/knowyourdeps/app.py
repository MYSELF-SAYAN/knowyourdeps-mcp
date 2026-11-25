"""FastAPI application providing HTTP endpoints for all KnowYourDeps capabilities."""

from contextlib import asynccontextmanager
from typing import Annotated

import uvicorn
from fastapi import Depends, FastAPI, Header, HTTPException, status

from knowyourdeps.alternatives import get_alternatives
from knowyourdeps.config import settings
from knowyourdeps.fix_guidance import generate_fix_guidance
from knowyourdeps.http_client import close_http_client, get_http_client
from knowyourdeps.models import (
    AlternativePackage,
    FixGuidance,
    FixGuidanceInput,
    ParseLockFileInput,
    ParseManifestInput,
    ParsePackageJsonInput,
    ParseRequirementsInput,
    ParseResult,
    ReportCsvInput,
    ReportMdInput,
    ReportOutput,
    ScanInput,
    ScanResult,
    SuggestAlternativesInput,
)
from knowyourdeps.parsers import (
    parse_manifest,
    parse_package_json,
    parse_package_lock,
    parse_requirements,
)
from knowyourdeps.reporters import generate_csv_report, generate_markdown_report


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Eagerly initialize HTTP client connection pool
    get_http_client()
    yield
    # Gracefully close connections on shutdown
    await close_http_client()


app = FastAPI(
    title="KnowYourDeps API",
    description="Dependency security intelligence, vulnerability scanner, and compliance reporting engine.",
    version="1.0.0",
    lifespan=lifespan,
)


# ---------------------------------------------------------------------------
# Future-Proof Authentication Middleware (FastAPI Depends)
# ---------------------------------------------------------------------------
async def verify_api_key(
    x_api_key: Annotated[str | None, Header(alias="X-API-Key")] = None,
) -> str | None:
    """Validate optional API key. Allows all traffic if no key is configured on server."""
    if not settings.knowyourdeps_api_key:
        return None  # Unauthenticated mode (default for v1)

    if not x_api_key or x_api_key != settings.knowyourdeps_api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-API-Key header.",
        )
    return x_api_key


# ---------------------------------------------------------------------------
# HTTP API Routes
# ---------------------------------------------------------------------------
@app.get("/health", tags=["System"])
async def health_check():
    """Service health and version status."""
    return {
        "status": "healthy",
        "service": "knowyourdeps-mcp",
        "version": "1.0.0",
        "auth_enabled": bool(settings.knowyourdeps_api_key),
    }


@app.post("/api/parse/requirements", response_model=ParseResult, tags=["Parsers"])
async def api_parse_requirements(
    payload: ParseRequirementsInput,
    _auth: Annotated[str | None, Depends(verify_api_key)] = None,
):
    """Parse Python requirements.txt content or file path."""
    return parse_requirements(payload)


@app.post("/api/parse/package-json", response_model=ParseResult, tags=["Parsers"])
async def api_parse_package_json(
    payload: ParsePackageJsonInput,
    _auth: Annotated[str | None, Depends(verify_api_key)] = None,
):
    """Parse npm package.json manifest content or file path."""
    return parse_package_json(payload)


@app.post("/api/parse/lock-file", response_model=ParseResult, tags=["Parsers"])
async def api_parse_lock_file(
    payload: ParseLockFileInput,
    _auth: Annotated[str | None, Depends(verify_api_key)] = None,
):
    """Parse npm package-lock.json resolved dependency tree."""
    return parse_package_lock(payload)


@app.post("/api/parse/manifest", response_model=ParseResult, tags=["Parsers"])
async def api_parse_manifest(
    payload: ParseManifestInput,
    _auth: Annotated[str | None, Depends(verify_api_key)] = None,
):
    """Auto-detect and parse any Python or npm manifest/lockfile."""
    return parse_manifest(payload)


@app.post("/api/scan", response_model=ScanResult, tags=["Scanner"])
async def api_scan(
    payload: ScanInput,
    _auth: Annotated[str | None, Depends(verify_api_key)] = None,
):
    """Scan list of packages against OSV, deps.dev, NVD, and GitHub."""
    client = get_http_client()
    from knowyourdeps.scanner import execute_scan

    return await execute_scan(client, payload)


@app.post("/api/report/markdown", response_model=ReportOutput, tags=["Reporting"])
async def api_report_markdown(
    payload: ReportMdInput,
    _auth: Annotated[str | None, Depends(verify_api_key)] = None,
):
    """Generate comprehensive Markdown compliance audit report."""
    return generate_markdown_report(payload)


@app.post("/api/report/csv", response_model=ReportOutput, tags=["Reporting"])
async def api_report_csv(
    payload: ReportCsvInput,
    _auth: Annotated[str | None, Depends(verify_api_key)] = None,
):
    """Generate 21-column Excel-compatible CSV dataset."""
    return generate_csv_report(payload)


@app.post(
    "/api/alternatives",
    response_model=list[AlternativePackage],
    tags=["Recommendations"],
)
async def api_alternatives(
    payload: SuggestAlternativesInput,
    _auth: Annotated[str | None, Depends(verify_api_key)] = None,
):
    """Suggest safer, actively maintained drop-in package replacements."""
    client = get_http_client()
    return await get_alternatives(client, payload)


@app.post("/api/fix", response_model=FixGuidance, tags=["Remediation"])
async def api_fix_guidance(
    payload: FixGuidanceInput,
    _auth: Annotated[str | None, Depends(verify_api_key)] = None,
):
    """Generate concrete CLI upgrade commands and step-by-step remediation advice."""
    client = get_http_client()
    return await generate_fix_guidance(client, payload)


def start():
    """Start uvicorn server."""
    uvicorn.run(
        "knowyourdeps.app:app",
        host=settings.host,
        port=settings.port,
        reload=settings.debug,
    )
