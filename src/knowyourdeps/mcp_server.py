"""KnowYourDeps Model Context Protocol (MCP) Server.

Exposes dependency manifest parsers, vulnerability scanning, and reporting tools for AI agents.
"""

from collections.abc import Callable
from typing import Any, Literal

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import ValidationError
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse

from knowyourdeps.alternatives import get_alternatives
from knowyourdeps.fix_guidance import generate_fix_guidance
from knowyourdeps.http_client import get_http_client
from knowyourdeps.models import (
    AlternativePackage,
    Ecosystem,
    FixGuidance,
    FixGuidanceInput,
    PackageTarget,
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
    parse_manifest as run_parse_manifest,
)
from knowyourdeps.parsers import (
    parse_package_json,
    parse_package_lock,
    parse_requirements,
)
from knowyourdeps.reporters import generate_csv_report, generate_markdown_report

# Initialize the Model Context Protocol Server
mcp = MCPServer(
    name="knowyourdeps",
    description="Dependency security intelligence, multi-engine CVE scanner, and compliance reporting engine.",
    instructions="""Use this server to perform comprehensive dependency security audits:
1. Parse dependency manifests and lockfiles (requirements.txt, pyproject.toml, uv.lock, poetry.lock, package.json, package-lock.json, yarn.lock, pnpm-lock.yaml).
   NOTE: When connected to a remote cloud MCP endpoint, read files locally and pass text or JSON via 'content' (the remote server cannot read local disk 'file_path' values).
2. Scan packages and exact versions against OSV.dev, deps.dev, NVD, and GitHub Advisories.
3. Generate detailed human-readable Markdown reports (with clean packages, affected CVEs, fix guidance, and alternatives).
4. Generate machine-readable 21-column CSV reports with UTF-8 BOM encoding for compliance and Excel review.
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
    include_clean_packages: bool = True,
) -> ReportOutput:
    """Generate a comprehensive Markdown compliance audit report from vulnerability scan results.

    Includes executive summary, clean packages table, vulnerable packages with CVE details,
    remediation commands, and modern alternatives. Returns full Markdown in 'content' (write
    that locally when using a remote MCP server).

    Args:
        scan_result: The complete ScanResult object returned by scan_vulnerabilities.
        output_path: Target path for markdown report (default: 'output/vulnerability-report.md').
        project_name: Title of the project to display in the header.
        include_alternatives: Whether to suggest replacement packages.
        include_clean_packages: Whether to include clean packages with 0 CVEs (set false for CVE-only report).
    """
    return _run_tool_sync(
        lambda: generate_markdown_report(
            ReportMdInput(
                scan_result=scan_result,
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
) -> ReportOutput:
    """Generate a 21-column Excel-compatible CSV audit report from vulnerability scan results.

    Contains one row per vulnerability, plus clean rows with status=CLEAN for verified zero-CVE packages.
    Returns full UTF-8 BOM CSV in 'content' (write that locally when using a remote MCP server).

    Args:
        scan_result: The complete ScanResult object returned by scan_vulnerabilities.
        output_path: Target path for CSV report (default: 'output/vulnerability-report.csv').
        include_clean_packages: Whether to include clean packages with 0 CVEs (set false for CVE-only export).
    """
    return _run_tool_sync(
        lambda: generate_csv_report(
            ReportCsvInput(
                scan_result=scan_result,
                output_path=output_path,
                include_clean_packages=include_clean_packages,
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
) -> list[AlternativePackage]:
    """Find safe, modern, actively maintained drop-in package replacements for a vulnerable dependency.

    Args:
        name: Target package name (e.g. 'lodash', 'request', 'moment').
        ecosystem: Ecosystem ('npm' or 'pypi').
        limit: Maximum number of suggestions to return (1-20).
    """
    client = get_http_client()
    payload = SuggestAlternativesInput(name=name, ecosystem=ecosystem, limit=limit)
    return await get_alternatives(client, payload)


# ---------------------------------------------------------------------------
# Tool 9: get_fix_guidance
# ---------------------------------------------------------------------------
@mcp.tool()
async def get_fix_guidance(
    package_name: str,
    current_version: str,
    ecosystem: Literal["npm", "pypi"] = "npm",
    vulnerability_id: str = "",
) -> FixGuidance:
    """Generate exact CLI upgrade commands and step-by-step remediation instructions for an advisory.

    Args:
        package_name: Package name requiring remediation.
        current_version: Currently installed version.
        ecosystem: Ecosystem ('npm' or 'pypi').
        vulnerability_id: Target CVE or GHSA identifier.
    """
    client = get_http_client()
    payload = FixGuidanceInput(
        package_name=package_name,
        current_version=current_version,
        ecosystem=ecosystem,
        vulnerability_id=vulnerability_id,
    )
    return await generate_fix_guidance(client, payload)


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
