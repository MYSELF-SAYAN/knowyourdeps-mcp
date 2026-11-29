"""FastAPI application providing HTTP endpoints for all KnowYourDeps capabilities."""

from contextlib import asynccontextmanager
from typing import Annotated

import uvicorn
from fastapi import Depends, FastAPI, Header, HTTPException, status

from knowyourdeps.alternatives import get_alternatives
from knowyourdeps.co_solver import generate_upgrade_plan
from knowyourdeps.config import settings
from knowyourdeps.fix_guidance import generate_fix_guidance
from knowyourdeps.graph import build_dependency_graph
from knowyourdeps.http_client import close_http_client, get_http_client
from knowyourdeps.install_preview import preview_package_install
from knowyourdeps.models import (
    AlternativePackage,
    DependencyOriginsInput,
    DependencyOriginsResult,
    FixGuidance,
    FixGuidanceInput,
    FullDependencyMermaidInput,
    GenerateOverridesInput,
    GenerateRemediationMermaidInput,
    GenerateVulnerabilityMermaidInput,
    InstallPreviewResult,
    MermaidDiagramOutput,
    OverrideResolutionsResult,
    PackageTarget,
    ParseLockFileInput,
    ParseManifestInput,
    ParsePackageJsonInput,
    ParseRequirementsInput,
    ParseResult,
    PreviewInstallInput,
    ReportCsvInput,
    ReportMdInput,
    ReportOutput,
    ResolveSafeUpgradeInput,
    SafeVersionResult,
    ScanInput,
    ScanResult,
    SimulateUpgradeInput,
    SimulationResult,
    SuggestAlternativesInput,
    SuggestedChangesMdInput,
    UpgradePlan,
    UpgradePlanInput,
)
from knowyourdeps.origins import analyze_dependency_origins
from knowyourdeps.overrides import generate_override_resolutions
from knowyourdeps.parsers import (
    parse_manifest,
    parse_package_json,
    parse_package_lock,
    parse_requirements,
)
from knowyourdeps.reporters import (
    generate_csv_report,
    generate_markdown_report,
    generate_suggested_changes_report,
)
from knowyourdeps.resolver import find_best_safe_version
from knowyourdeps.simulator import simulate_upgrade
from knowyourdeps.visualizer import (
    generate_full_dependency_mermaid,
    generate_remediation_mermaid,
    generate_vulnerability_mermaid,
)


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
    """Generate 23-column Excel-compatible CSV dataset."""
    return generate_csv_report(payload)


@app.post("/api/report/suggested-changes", response_model=ReportOutput, tags=["Reporting"])
async def api_report_suggested_changes(
    payload: SuggestedChangesMdInput,
    _auth: Annotated[str | None, Depends(verify_api_key)] = None,
):
    """Generate plain-English developer remediation and simulation action plan."""
    return generate_suggested_changes_report(payload)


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


@app.post("/api/resolve", response_model=SafeVersionResult, tags=["Remediation"])
async def api_resolve_safe_upgrade(
    payload: ResolveSafeUpgradeInput,
    _auth: Annotated[str | None, Depends(verify_api_key)] = None,
):
    """Resolve the safest CVE-free upgrade compatible with all installed consumer constraints."""
    client = get_http_client()
    graph = await build_dependency_graph(
        packages=payload.installed_packages,
        lockfile_content=payload.lockfile_content,
        manifest_content=payload.manifest_content,
        client=client,
        populate_from_registry=True,
    )
    graph.add_node(payload.package_name, payload.current_version, payload.ecosystem)
    return await find_best_safe_version(
        client,
        payload.package_name,
        payload.current_version,
        payload.ecosystem,
        graph=graph,
    )


@app.post("/api/simulate", response_model=SimulationResult, tags=["Remediation"])
async def api_simulate_upgrade(
    payload: SimulateUpgradeInput,
    _auth: Annotated[str | None, Depends(verify_api_key)] = None,
):
    """Simulate an upgrade and report broken consumers, broken dependencies, new CVEs, and cascades."""
    client = get_http_client()
    graph = await build_dependency_graph(
        packages=payload.installed_packages,
        lockfile_content=payload.lockfile_content,
        client=client,
        populate_from_registry=True,
    )
    graph.add_node(payload.package_name, payload.current_version, payload.ecosystem)
    return await simulate_upgrade(
        client,
        payload.package_name,
        payload.current_version,
        payload.target_version,
        payload.ecosystem,
        graph,
    )


@app.post("/api/plan", response_model=UpgradePlan, tags=["Remediation"])
async def api_upgrade_plan(
    payload: UpgradePlanInput,
    _auth: Annotated[str | None, Depends(verify_api_key)] = None,
):
    """Generate a non-breaking, topologically ordered multi-package upgrade plan."""
    client = get_http_client()
    targets = [
        PackageTarget(name=p.name, version=p.version, ecosystem=p.ecosystem, group=p.group)
        for p in payload.scan_result.packages
    ]
    graph = await build_dependency_graph(
        packages=targets,
        lockfile_content=payload.lockfile_content,
        manifest_content=payload.manifest_content,
        client=client,
        populate_from_registry=True,
    )
    return await generate_upgrade_plan(client, payload.scan_result, graph, strategy=payload.strategy)


@app.post("/api/graph/origins", response_model=DependencyOriginsResult, tags=["Graph & Origins"])
async def api_dependency_origins(
    payload: DependencyOriginsInput,
    _auth: Annotated[str | None, Depends(verify_api_key)] = None,
):
    """Distinguish direct manifest packages from transitive child chains across npm and PyPI."""
    client = get_http_client()
    return await analyze_dependency_origins(payload, client=client)


@app.post("/api/remediate/overrides", response_model=OverrideResolutionsResult, tags=["Remediation"])
async def api_override_resolutions(
    payload: GenerateOverridesInput,
    _auth: Annotated[str | None, Depends(verify_api_key)] = None,
):
    """Generate npm overrides and Python constraints snippets for pinned transitive packages."""
    client = get_http_client()
    return await generate_override_resolutions(payload, client=client)


@app.post("/api/visualize/vulnerabilities", response_model=MermaidDiagramOutput, tags=["Visualizations"])
async def api_visualize_vulnerabilities(
    payload: GenerateVulnerabilityMermaidInput,
    _auth: Annotated[str | None, Depends(verify_api_key)] = None,
):
    """Render a sanitized Mermaid flowchart visualizing supply-chain CVE exposure."""
    return await generate_vulnerability_mermaid(payload)


@app.post("/api/visualize/remediation", response_model=MermaidDiagramOutput, tags=["Visualizations"])
async def api_visualize_remediation(
    payload: GenerateRemediationMermaidInput,
    _auth: Annotated[str | None, Depends(verify_api_key)] = None,
):
    """Render a sanitized Mermaid flowchart outlining ordered remediation steps."""
    return generate_remediation_mermaid(payload)


@app.post("/api/visualize/dependency-graph", response_model=MermaidDiagramOutput, tags=["Visualizations"])
async def api_visualize_full_dependency_graph(
    payload: FullDependencyMermaidInput,
    _auth: Annotated[str | None, Depends(verify_api_key)] = None,
):
    """Render a full visually styled Mermaid dependency graph including all transitive dependencies."""
    client = get_http_client()
    return await generate_full_dependency_mermaid(payload, client=client)


@app.post("/api/preview/install", response_model=InstallPreviewResult, tags=["Remediation"])
async def api_preview_install(
    payload: PreviewInstallInput,
    _auth: Annotated[str | None, Depends(verify_api_key)] = None,
):
    """Dry-run installing a package and predict full transitive dependencies, conflicts, and CVEs."""
    client = get_http_client()
    return await preview_package_install(client, payload)


def start():
    """Start uvicorn server."""
    uvicorn.run(
        "knowyourdeps.app:app",
        host=settings.host,
        port=settings.port,
        reload=settings.debug,
    )
