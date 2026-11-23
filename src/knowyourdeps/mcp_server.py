"""KnowYourDeps Model Context Protocol (MCP) Server.

Exposes 8 security audit and vulnerability analysis tools for AI agents.
"""

from typing import Literal

from mcp.server.mcpserver import MCPServer
from starlette.requests import Request
from starlette.responses import JSONResponse

from knowyourdeps.alternatives import get_alternatives
from knowyourdeps.fix_guidance import generate_fix_guidance
from knowyourdeps.http_client import get_http_client
from knowyourdeps.models import (
    AlternativePackage,
    FixGuidance,
    FixGuidanceInput,
    PackageTarget,
    ParseLockFileInput,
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
1. Parse Python requirements.txt or npm package.json/package-lock.json.
2. Scan packages and exact versions against OSV.dev, deps.dev, NVD, and GitHub Advisories.
3. Generate detailed human-readable Markdown reports (with clean packages, affected CVEs, fix guidance, and alternatives).
4. Generate machine-readable 21-column CSV reports with UTF-8 BOM encoding for compliance and Excel review.
""",
)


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
    content: str | None = None,
    file_path: str | None = None,
) -> ParseResult:
    """Parse a Python requirements.txt file and extract package names, version constraints, and extras.

    Args:
        content: Raw text content of requirements.txt (optional if file_path is provided).
        file_path: Absolute file path to requirements.txt (optional if content is provided).
    """
    payload = ParseRequirementsInput(content=content, file_path=file_path)
    return parse_requirements(payload)


# ---------------------------------------------------------------------------
# Tool 2: parse_package_json
# ---------------------------------------------------------------------------
@mcp.tool()
def parse_package_json_manifest(
    content: str | None = None,
    file_path: str | None = None,
    include_dev: bool = True,
) -> ParseResult:
    """Parse an npm package.json manifest to extract declared dependency constraints and groups.

    Args:
        content: Raw JSON text of package.json (optional if file_path is provided).
        file_path: Absolute file path to package.json (optional if content is provided).
        include_dev: Whether to include devDependencies (default: True).
    """
    payload = ParsePackageJsonInput(content=content, file_path=file_path, include_dev=include_dev)
    return parse_package_json(payload)


# ---------------------------------------------------------------------------
# Tool 3: parse_lock_file
# ---------------------------------------------------------------------------
@mcp.tool()
def parse_lock_file(
    content: str | None = None,
    file_path: str | None = None,
    max_depth: int = -1,
) -> ParseResult:
    """Parse an npm package-lock.json (v1, v2, or v3) to extract exact pinned versions for every installed package.

    Args:
        content: Raw JSON text of package-lock.json (optional if file_path is provided).
        file_path: Absolute file path to package-lock.json (optional if content is provided).
        max_depth: Max dependency depth to traverse (-1 for unlimited).
    """
    payload = ParseLockFileInput(content=content, file_path=file_path, max_depth=max_depth)
    return parse_package_lock(payload)


# ---------------------------------------------------------------------------
# Tool 4: scan_vulnerabilities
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
# Tool 5: generate_vulnerability_report_md
# ---------------------------------------------------------------------------
@mcp.tool()
def generate_vulnerability_report_md(
    scan_result: ScanResult,
    output_path: str = "output/vulnerability-report.md",
    project_name: str = "Project",
    include_alternatives: bool = True,
) -> ReportOutput:
    """Generate a comprehensive Markdown compliance audit report from vulnerability scan results.

    Includes executive summary, clean packages table, vulnerable packages with CVE details,
    remediation commands, and modern alternatives. Saves by default into the 'output/' folder.

    Args:
        scan_result: The complete ScanResult object returned by scan_vulnerabilities.
        output_path: Target path for markdown report (default: 'output/vulnerability-report.md').
        project_name: Title of the project to display in the header.
        include_alternatives: Whether to suggest replacement packages.
    """
    payload = ReportMdInput(
        scan_result=scan_result,
        output_path=output_path,
        project_name=project_name,
        include_alternatives=include_alternatives,
    )
    return generate_markdown_report(payload)


# ---------------------------------------------------------------------------
# Tool 6: generate_vulnerability_report_csv
# ---------------------------------------------------------------------------
@mcp.tool()
def generate_vulnerability_report_csv(
    scan_result: ScanResult,
    output_path: str = "output/vulnerability-report.csv",
) -> ReportOutput:
    """Generate a 21-column Excel-compatible CSV audit report from vulnerability scan results.

    Contains one row per vulnerability, plus clean rows with status=CLEAN for verified zero-CVE packages.
    Includes UTF-8 BOM encoding for Microsoft Excel. Saves by default into the 'output/' folder.

    Args:
        scan_result: The complete ScanResult object returned by scan_vulnerabilities.
        output_path: Target path for CSV report (default: 'output/vulnerability-report.csv').
    """
    payload = ReportCsvInput(scan_result=scan_result, output_path=output_path)
    return generate_csv_report(payload)


# ---------------------------------------------------------------------------
# Tool 7: suggest_alternatives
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
# Tool 8: get_fix_guidance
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


def main():
    """Run the MCP server over stdio, SSE, or streamable-http for AI agent tool integration."""
    import argparse

    parser = argparse.ArgumentParser(description="KnowYourDeps MCP Server")
    parser.add_argument(
        "--transport",
        choices=["stdio", "sse", "streamable-http"],
        default="stdio",
        help="Transport protocol: 'stdio' for CLI / desktop agents, 'sse' or 'streamable-http' for live web hosting (default: stdio)",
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


if __name__ == "__main__":
    main()
