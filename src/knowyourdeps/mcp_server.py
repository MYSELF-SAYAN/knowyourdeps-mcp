"""KnowYourDeps Model Context Protocol (MCP) Server.

Exposes dependency manifest parsers, vulnerability scanning, and reporting tools for AI agents.
"""

from collections.abc import Awaitable, Callable
from typing import Any, Literal

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import ValidationError
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse

from knowyourdeps.alternatives import get_alternatives
from knowyourdeps.co_solver import generate_upgrade_plan
from knowyourdeps.fix_guidance import generate_fix_guidance
from knowyourdeps.graph import build_dependency_graph
from knowyourdeps.http_client import get_http_client
from knowyourdeps.models import (
    AlternativePackage,
    Ecosystem,
    FixGuidance,
    FixGuidanceInput,
    JsonContent,
    PackageTarget,
    ParseLockFileInput,
    ParseManifestInput,
    ParsePackageJsonInput,
    ParseRequirementsInput,
    ParseResult,
    ReportCsvInput,
    ReportMdInput,
    ReportOutput,
    SafeVersionResult,
    ScanInput,
    ScanResult,
    SimulationResult,
    SuggestAlternativesInput,
    SuggestedChangesMdInput,
    UpgradePlan,
)
from knowyourdeps.parsers import (
    parse_manifest as run_parse_manifest,
)
from knowyourdeps.parsers import (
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

# Initialize the Model Context Protocol Server
mcp = MCPServer(
    name="knowyourdeps",
    description="Dependency security intelligence, non-breaking upgrade planner, multi-engine CVE scanner, and compliance reporting engine.",
    instructions="""Use this server to perform comprehensive dependency security audits and safe remediation planning:
1. Parse dependency manifests and lockfiles (requirements.txt, pyproject.toml, uv.lock, poetry.lock, package.json, package-lock.json, yarn.lock, pnpm-lock.yaml).
   NOTE: When connected to a remote cloud MCP endpoint, read files locally and pass text or JSON via 'content' (the remote server cannot read local disk 'file_path' values).
2. Scan packages and exact versions against OSV.dev, deps.dev, NVD, and GitHub Advisories.
3. Resolve safest CVE-free compatible upgrades (resolve_safe_upgrade), preview breakage chains (simulate_upgrade_impact), and generate ordered non-breaking multi-package upgrade plans (get_upgrade_plan).
4. Generate unified hyperlinked Markdown vulnerability reports (generate_vulnerability_report_md), developer action plans (generate_suggested_changes_md), and 23-column UTF-8 BOM CSV datasets (generate_vulnerability_report_csv).
""",
)


def _run_tool_sync[T](fn: Callable[..., T], *args: Any, **kwargs: Any) -> T:
    """Execute a synchronous tool handler and convert user-facing errors into explicit ToolErrors."""
    try:
        return fn(*args, **kwargs)
    except ToolError:
        raise
    except (FileNotFoundError, IsADirectoryError, ValueError, TypeError, ValidationError) as exc:
        raise ToolError(str(exc)) from exc


async def _run_tool_async[T](fn: Callable[..., Awaitable[T]], *args: Any, **kwargs: Any) -> T:
    """Execute an async tool handler and convert user-facing validation errors into explicit ToolErrors."""
    try:
        return await fn(*args, **kwargs)
    except ToolError:
        raise
    except (FileNotFoundError, IsADirectoryError, ValueError, TypeError, ValidationError) as exc:
        raise ToolError(str(exc)) from exc


# ---------------------------------------------------------------------------
# Health Check Route for Cloud Orchestration & Uptime Pinging
# ---------------------------------------------------------------------------
@mcp.custom_route("/health", methods=["GET"])
async def health_check_route(request: Request) -> JSONResponse:
    """Service health check endpoint for cloud load balancers and uptime monitors."""
    return JSONResponse(
        {
            "status": "healthy",
            "service": "knowyourdeps-mcp",
            "version": "1.0.0",
        }
    )


# ---------------------------------------------------------------------------
# Tool 1: parse_requirements_txt
# ---------------------------------------------------------------------------
@mcp.tool()
def parse_requirements_txt(
    content: str | list[str] | None = None,
    file_path: str | None = None,
) -> ParseResult:
    """Parse a Python requirements.txt file and extract package names, constraints, and pinned versions.

    Args:
        content: Raw text content (or line list) of requirements.txt. Prefer this over file_path on remote servers.
        file_path: Local file path to requirements.txt (for local stdio servers only).
    """
    return _run_tool_sync(lambda: parse_requirements(ParseRequirementsInput(content=content, file_path=file_path)))


# ---------------------------------------------------------------------------
# Tool 2: parse_package_json_manifest
# ---------------------------------------------------------------------------
@mcp.tool()
def parse_package_json_manifest(
    content: str | dict[str, Any] | None = None,
    file_path: str | None = None,
    include_dev: bool = True,
) -> ParseResult:
    """Parse an npm package.json manifest to extract declared dependency constraints and groups.

    Args:
        content: Raw JSON string or parsed JSON object of package.json. Prefer this over file_path on remote servers.
        file_path: Local file path to package.json (for local stdio servers only).
        include_dev: Whether to include devDependencies (default: True).
    """
    return _run_tool_sync(
        lambda: parse_package_json(ParsePackageJsonInput(content=content, file_path=file_path, include_dev=include_dev))
    )


# ---------------------------------------------------------------------------
# Tool 3: parse_lock_file
# ---------------------------------------------------------------------------
@mcp.tool()
def parse_lock_file(
    content: str | dict[str, Any] | None = None,
    file_path: str | None = None,
    max_depth: int = -1,
) -> ParseResult:
    """Parse an npm package-lock.json (v1, v2, or v3) to extract exact pinned versions for every installed package.

    Args:
        content: Raw JSON string or parsed JSON object of package-lock.json. Prefer this over file_path on remote servers.
        file_path: Local file path to package-lock.json (for local stdio servers only).
        max_depth: Max dependency depth to traverse (-1 for unlimited).
    """
    return _run_tool_sync(
        lambda: parse_package_lock(ParseLockFileInput(content=content, file_path=file_path, max_depth=max_depth))
    )


# ---------------------------------------------------------------------------
# Tool 4: parse_manifest (Auto-detect any Python or npm manifest/lockfile)
# ---------------------------------------------------------------------------
@mcp.tool()
def parse_manifest(
    content: str | dict[str, Any] | list[str] | None = None,
    file_path: str | None = None,
    filename: str | None = None,
    ecosystem: Ecosystem | None = None,
    include_dev: bool = True,
    max_depth: int = -1,
) -> ParseResult:
    """Auto-detect and parse any Python or npm manifest/lockfile into package names and versions.

    Supports requirements.txt, pyproject.toml (PEP 621/735/Poetry), uv.lock, poetry.lock,
    package.json, package-lock.json (v1/v2/v3), yarn.lock (v1/Berry), and pnpm-lock.yaml.

    Args:
        content: Raw manifest text, line list, or parsed JSON object. Prefer this on remote servers.
        file_path: Local file path (for local stdio servers only).
        filename: Optional filename hint (e.g. 'pyproject.toml', 'yarn.lock', 'pnpm-lock.yaml').
        ecosystem: Optional ecosystem hint ('npm' or 'pypi').
        include_dev: Whether to include development dependencies (default: True).
        max_depth: Maximum dependency depth for lockfiles (-1 for unlimited).
    """
    return _run_tool_sync(
        lambda: run_parse_manifest(
            ParseManifestInput(
                content=content,
                file_path=file_path,
                filename=filename,
                ecosystem=ecosystem,
                include_dev=include_dev,
                max_depth=max_depth,
            )
        )
    )


# ---------------------------------------------------------------------------
# Tool 5: scan_vulnerabilities
# ---------------------------------------------------------------------------
@mcp.tool()
async def scan_vulnerabilities(
    packages: list[PackageTarget],
    include_transitive: bool = False,
    severity_threshold: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "ALL"] = "ALL",
) -> ScanResult:
    """Audit a list of packages and versions against OSV.dev, Google deps.dev, NVD NIST 2.0, and GitHub Security Advisories.

    Filters false positives using semver range matching (introduced, fixed, last_affected).

    Args:
        packages: List of packages to audit, each having name, version, ecosystem ('npm' or 'pypi'), and group.
        include_transitive: Whether to perform recursive supply chain inspection.
        severity_threshold: Minimum severity to report ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', or 'ALL').
    """
    client = get_http_client()
    from knowyourdeps.scanner import execute_scan

    payload = ScanInput(
        packages=packages,
        include_transitive=include_transitive,
        severity_threshold=severity_threshold,
    )
    return await execute_scan(client, payload)


# ---------------------------------------------------------------------------
# Tool 6: generate_vulnerability_report_md
# ---------------------------------------------------------------------------
@mcp.tool()
def generate_vulnerability_report_md(
    scan_result: ScanResult,
    output_path: str = "output/vulnerability-report.md",
    project_name: str = "Project",
    include_alternatives: bool = True,
    include_clean_packages: bool = False,
    upgrade_plan: UpgradePlan | None = None,
    simulations: dict[str, SimulationResult] | None = None,
    alternatives: dict[str, list[AlternativePackage]] | None = None,
) -> ReportOutput:
    """Generate a hyperlinked Markdown vulnerability audit report with unified per-package remediation.

    Groups CVEs per package with ONE single simulated CVE-free target version instead of conflicting
    per-CVE install commands, hyperlinks every CVE/GHSA/OSV/package URL, and omits clean packages by
    default unless requested (`include_clean_packages=True`).

    Args:
        scan_result: The complete ScanResult object returned by scan_vulnerabilities.
        output_path: Target path for markdown report (default: 'output/vulnerability-report.md').
        project_name: Title of the project to display in the header.
        include_alternatives: Whether to include verified replacement packages when blocked or breaking.
        include_clean_packages: Whether to include clean packages table (default False; ask user first).
        upgrade_plan: Optional UpgradePlan from get_upgrade_plan for unified simulation-backed fixes.
        simulations: Optional per-package SimulationResult dictionary.
        alternatives: Optional per-package AlternativePackage list dictionary.
    """
    return _run_tool_sync(
        lambda: generate_markdown_report(
            ReportMdInput(
                scan_result=scan_result,
                upgrade_plan=upgrade_plan,
                simulations=simulations,
                alternatives=alternatives,
                output_path=output_path,
                project_name=project_name,
                include_alternatives=include_alternatives,
                include_clean_packages=include_clean_packages,
            )
        )
    )


# ---------------------------------------------------------------------------
# Tool 7: generate_vulnerability_report_csv
# ---------------------------------------------------------------------------
@mcp.tool()
def generate_vulnerability_report_csv(
    scan_result: ScanResult,
    output_path: str = "output/vulnerability-report.csv",
    include_clean_packages: bool = True,
    upgrade_plan: UpgradePlan | None = None,
) -> ReportOutput:
    """Generate a 23-column Excel-compatible CSV audit report from vulnerability scan results.

    Contains one row per vulnerability plus clean rows (status=CLEAN) and unified target version columns
    (`recommended_safe_version`, `upgrade_safety_status`). Returns full UTF-8 BOM CSV in 'content'.

    Args:
        scan_result: The complete ScanResult object returned by scan_vulnerabilities.
        output_path: Target path for CSV report (default: 'output/vulnerability-report.csv').
        include_clean_packages: Whether to include clean packages with 0 CVEs (default True for Excel).
        upgrade_plan: Optional UpgradePlan from get_upgrade_plan to populate unified target version columns.
    """
    return _run_tool_sync(
        lambda: generate_csv_report(
            ReportCsvInput(
                scan_result=scan_result,
                upgrade_plan=upgrade_plan,
                output_path=output_path,
                include_clean_packages=include_clean_packages,
            )
        )
    )


# ---------------------------------------------------------------------------
# Tool 13: generate_suggested_changes_md
# ---------------------------------------------------------------------------
@mcp.tool()
def generate_suggested_changes_md(
    scan_result: ScanResult,
    upgrade_plan: UpgradePlan | None = None,
    simulations: dict[str, SimulationResult] | None = None,
    alternatives: dict[str, list[AlternativePackage]] | None = None,
    output_path: str = "output/suggested-changes.md",
    project_name: str = "Project",
    manifest_files: list[str] | None = None,
) -> ReportOutput:
    """Generate a plain-English developer remediation & simulation action plan (`output/suggested-changes.md`).

    Combines scan findings and co-solver simulation results across npm and PyPI into step-by-step
    ordered upgrade commands, blast-radius proofs, pinned drop-in alternatives, rollback commands,
    and a phased future hardening roadmap.

    Args:
        scan_result: ScanResult returned by scan_vulnerabilities.
        upgrade_plan: UpgradePlan returned by get_upgrade_plan (strongly recommended).
        simulations: Optional per-package SimulationResult dictionary.
        alternatives: Optional per-package AlternativePackage list dictionary.
        output_path: Target path for the action plan (default: 'output/suggested-changes.md').
        project_name: Project title for report header.
        manifest_files: List of scanned manifest/lockfile filenames for traceability.
    """
    return _run_tool_sync(
        lambda: generate_suggested_changes_report(
            SuggestedChangesMdInput(
                scan_result=scan_result,
                upgrade_plan=upgrade_plan,
                simulations=simulations,
                alternatives=alternatives,
                output_path=output_path,
                project_name=project_name,
                manifest_files=list(manifest_files or []),
            )
        )
    )


# ---------------------------------------------------------------------------
# Tool 8: suggest_alternatives
# ---------------------------------------------------------------------------
@mcp.tool()
async def suggest_alternatives(
    name: str,
    ecosystem: Literal["npm", "pypi"] = "npm",
    limit: int = 5,
    installed_packages: list[PackageTarget] | None = None,
) -> list[AlternativePackage]:
    """Find safe, modern, actively maintained drop-in package replacements for a vulnerable dependency.

    Args:
        name: Target package name (e.g. 'lodash', 'request', 'moment').
        ecosystem: Ecosystem ('npm' or 'pypi').
        limit: Maximum number of suggestions to return (1-20).
        installed_packages: Optional installed packages to check dependency compatibility against.
    """
    client = get_http_client()
    return await _run_tool_async(
        lambda: get_alternatives(
            client,
            SuggestAlternativesInput(
                name=name,
                ecosystem=ecosystem,
                limit=limit,
                installed_packages=installed_packages,
            ),
        )
    )


# ---------------------------------------------------------------------------
# Tool 9: get_fix_guidance
# ---------------------------------------------------------------------------
@mcp.tool()
async def get_fix_guidance(
    package_name: str,
    current_version: str,
    ecosystem: Literal["npm", "pypi"] = "npm",
    vulnerability_id: str = "",
    installed_packages: list[PackageTarget] | None = None,
) -> FixGuidance:
    """Generate exact CLI upgrade commands and dependency-aware remediation instructions for an advisory.

    Args:
        package_name: Package name requiring remediation.
        current_version: Currently installed version.
        ecosystem: Ecosystem ('npm' or 'pypi').
        vulnerability_id: Target CVE or GHSA identifier.
        installed_packages: Optional installed packages for compatibility checking.
    """
    client = get_http_client()
    return await _run_tool_async(
        lambda: generate_fix_guidance(
            client,
            FixGuidanceInput(
                package_name=package_name,
                current_version=current_version,
                ecosystem=ecosystem,
                vulnerability_id=vulnerability_id,
                installed_packages=installed_packages,
            ),
        )
    )


# ---------------------------------------------------------------------------
# Tool 10: resolve_safe_upgrade
# ---------------------------------------------------------------------------
@mcp.tool()
async def resolve_safe_upgrade(
    package_name: str,
    current_version: str,
    ecosystem: Literal["npm", "pypi"] = "npm",
    installed_packages: list[PackageTarget] | None = None,
    lockfile_content: JsonContent | list[str] | None = None,
    manifest_content: JsonContent | list[str] | None = None,
) -> SafeVersionResult:
    """Find the highest version of a package that is CVE-free AND compatible with all consumer constraints.

    Args:
        package_name: Package to upgrade.
        current_version: Currently installed version.
        ecosystem: 'npm' or 'pypi'.
        installed_packages: Other packages in the project (for constraint checking).
        lockfile_content: Optional full lockfile content (text or JSON dict) to build the dependency graph.
        manifest_content: Optional manifest content (package.json / pyproject.toml / requirements.txt).
    """

    async def _run() -> SafeVersionResult:
        client = get_http_client()
        graph = await build_dependency_graph(
            packages=installed_packages,
            lockfile_content=lockfile_content,
            manifest_content=manifest_content,
            client=client,
            populate_from_registry=True,
        )
        graph.add_node(package_name, current_version, ecosystem)
        return await find_best_safe_version(client, package_name, current_version, ecosystem, graph=graph)

    return await _run_tool_async(_run)


# ---------------------------------------------------------------------------
# Tool 11: simulate_upgrade_impact
# ---------------------------------------------------------------------------
@mcp.tool()
async def simulate_upgrade_impact(
    package_name: str,
    current_version: str,
    target_version: str,
    ecosystem: Literal["npm", "pypi"] = "npm",
    installed_packages: list[PackageTarget] | None = None,
    lockfile_content: JsonContent | list[str] | None = None,
) -> SimulationResult:
    """Preview what happens when upgrading a package — reports broken consumers, broken dependencies, new CVEs, and cascades.

    Args:
        package_name: Package to simulate upgrading.
        current_version: Currently installed version.
        target_version: Candidate target version.
        ecosystem: 'npm' or 'pypi'.
        installed_packages: Other packages installed in the project.
        lockfile_content: Optional lockfile content (text or JSON dict) to populate constraints accurately.
    """

    async def _run() -> SimulationResult:
        client = get_http_client()
        graph = await build_dependency_graph(
            packages=installed_packages,
            lockfile_content=lockfile_content,
            client=client,
            populate_from_registry=True,
        )
        graph.add_node(package_name, current_version, ecosystem)
        return await simulate_upgrade(client, package_name, current_version, target_version, ecosystem, graph)

    return await _run_tool_async(_run)


# ---------------------------------------------------------------------------
# Tool 12: get_upgrade_plan
# ---------------------------------------------------------------------------
@mcp.tool()
async def get_upgrade_plan(
    scan_result: ScanResult,
    lockfile_content: JsonContent | list[str] | None = None,
    manifest_content: JsonContent | list[str] | None = None,
    strategy: Literal["conservative", "aggressive", "minimal"] = "conservative",
) -> UpgradePlan:
    """Generate a complete, ordered, non-breaking multi-package upgrade plan for all vulnerable dependencies.

    Resolves cascading conflicts (A -> B -> C), excludes versions with known CVEs or vulnerable new transitive deps,
    and attaches vetted alternatives when no conflict-free upgrade exists.

    Args:
        scan_result: Output returned by scan_vulnerabilities.
        lockfile_content: Optional lockfile content (text or JSON dict) for accurate constraint graph construction.
        manifest_content: Optional manifest (package.json / pyproject.toml / requirements.txt) for project bounds.
        strategy: 'conservative' (smallest safe bump), 'aggressive' (latest compatible CVE-free), or 'minimal' (CRITICAL/HIGH only).
    """

    async def _run() -> UpgradePlan:
        client = get_http_client()
        targets = [
            PackageTarget(name=p.name, version=p.version, ecosystem=p.ecosystem, group=p.group)
            for p in scan_result.packages
        ]
        graph = await build_dependency_graph(
            packages=targets,
            lockfile_content=lockfile_content,
            manifest_content=manifest_content,
            client=client,
            populate_from_registry=True,
        )
        return await generate_upgrade_plan(client, scan_result, graph, strategy=strategy)

    return await _run_tool_async(_run)


def build_dual_http_app(host: str = "0.0.0.0") -> Starlette:
    """Create a combined ASGI app serving Streamable HTTP (/mcp), legacy SSE (/sse), and /health."""
    http_app = mcp.streamable_http_app(host=host)
    sse_app = mcp.sse_app(host=host)

    existing_paths = {getattr(route, "path", None) for route in http_app.router.routes}
    for route in sse_app.routes:
        if getattr(route, "path", None) not in existing_paths:
            http_app.router.routes.append(route)
    return http_app


def _run_dual_server(host: str, port: int) -> None:
    """Run Uvicorn serving both /mcp Streamable HTTP and /sse legacy SSE transports."""
    import uvicorn

    app = build_dual_http_app(host=host)
    config = uvicorn.Config(
        app,
        host=host,
        port=port,
        log_level=mcp.settings.log_level.lower(),
    )
    uvicorn.run(app, host=host, port=port, log_level=config.log_level)


def main():
    """Run the MCP server over stdio, SSE, streamable-http, or dual HTTP+SSE for AI agent tool integration."""
    import argparse

    parser = argparse.ArgumentParser(description="KnowYourDeps MCP Server")
    parser.add_argument(
        "--transport",
        choices=["stdio", "sse", "streamable-http", "dual"],
        default="stdio",
        help="Transport protocol: 'stdio', 'sse', 'streamable-http', or 'dual' (/mcp + /sse) (default: stdio)",
    )
    parser.add_argument(
        "--host",
        default="0.0.0.0",
        help="Host address to bind network transports (default: 0.0.0.0)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8000,
        help="Port number to bind network transports (default: 8000)",
    )
    args = parser.parse_args()

    if args.transport == "stdio":
        mcp.run(transport="stdio")
    elif args.transport == "sse":
        mcp.run(transport="sse", host=args.host, port=args.port)
    elif args.transport == "streamable-http":
        mcp.run(transport="streamable-http", host=args.host, port=args.port)
    elif args.transport == "dual":
        _run_dual_server(host=args.host, port=args.port)


if __name__ == "__main__":
    main()
