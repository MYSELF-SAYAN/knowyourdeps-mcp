"""Centralized registry of all external API endpoints, data sources, and web URLs.

All upstream communication and external reference links must use the definitions
declared in this module.
"""

from urllib.parse import quote

# ---------------------------------------------------------------------------
# 1. OSV.dev (Open Source Vulnerabilities) — Free, unauthenticated
# ---------------------------------------------------------------------------
OSV_BASE_URL: str = "https://api.osv.dev/v1"
OSV_QUERY_ENDPOINT: str = f"{OSV_BASE_URL}/query"
OSV_QUERYBATCH_ENDPOINT: str = f"{OSV_BASE_URL}/querybatch"
OSV_VULNS_ENDPOINT: str = f"{OSV_BASE_URL}/vulns"
OSV_WEB_URL: str = "https://osv.dev/vulnerability"


def osv_vuln_url(vuln_id: str) -> str:
    """Return the direct OSV API endpoint for a specific vulnerability."""
    return f"{OSV_VULNS_ENDPOINT}/{quote(vuln_id)}"


def osv_web_url(vuln_id: str) -> str:
    """Return the public web record URL on osv.dev."""
    return f"{OSV_WEB_URL}/{quote(vuln_id)}"


# ---------------------------------------------------------------------------
# 2. Google deps.dev v3 — Free, unauthenticated package intelligence
# ---------------------------------------------------------------------------
DEPS_DEV_BASE_URL: str = "https://api.deps.dev/v3"
DEPS_DEV_SYSTEMS_ENDPOINT: str = f"{DEPS_DEV_BASE_URL}/systems"
DEPS_DEV_ADVISORIES_ENDPOINT: str = f"{DEPS_DEV_BASE_URL}/advisories"
DEPS_DEV_PROJECTS_ENDPOINT: str = f"{DEPS_DEV_BASE_URL}/projects"


def deps_dev_package_url(system: str, name: str) -> str:
    """Return package overview endpoint (e.g. system='NPM' or 'PYPI')."""
    return f"{DEPS_DEV_SYSTEMS_ENDPOINT}/{quote(system.upper())}/packages/{quote(name, safe='')}"


def deps_dev_version_url(system: str, name: str, version: str) -> str:
    """Return version intelligence endpoint."""
    return (
        f"{DEPS_DEV_SYSTEMS_ENDPOINT}/{quote(system.upper())}/packages/{quote(name, safe='')}/versions/{quote(version)}"
    )


def deps_dev_requirements_url(system: str, name: str, version: str) -> str:
    """Return declared requirements endpoint."""
    return f"{deps_dev_version_url(system, name, version)}:requirements"


def deps_dev_dependencies_url(system: str, name: str, version: str) -> str:
    """Return resolved dependency graph endpoint."""
    return f"{deps_dev_version_url(system, name, version)}:dependencies"


def deps_dev_advisory_url(advisory_id: str) -> str:
    """Return advisory detail endpoint on deps.dev."""
    return f"{DEPS_DEV_ADVISORIES_ENDPOINT}/{quote(advisory_id)}"


# ---------------------------------------------------------------------------
# 3. NVD (National Vulnerability Database) NIST 2.0
# ---------------------------------------------------------------------------
NVD_API_BASE_URL: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_VULN_DETAIL_WEB_URL: str = "https://nvd.nist.gov/vuln/detail"


def nvd_cve_detail_web_url(cve_id: str) -> str:
    """Return the official NIST NVD human-readable record URL."""
    return f"{NVD_VULN_DETAIL_WEB_URL}/{quote(cve_id.upper())}"


# ---------------------------------------------------------------------------
# 4. GitHub Security Advisories & API
# ---------------------------------------------------------------------------
GITHUB_API_BASE_URL: str = "https://api.github.com"
GITHUB_ADVISORIES_WEB_URL: str = "https://github.com/advisories"


def github_repo_advisories_url(owner: str, repo: str) -> str:
    """Return repository security advisories API endpoint."""
    return f"{GITHUB_API_BASE_URL}/repos/{quote(owner)}/{quote(repo)}/security-advisories"


def github_advisory_web_url(ghsa_id: str) -> str:
    """Return public GitHub Advisory database web URL."""
    return f"{GITHUB_ADVISORIES_WEB_URL}/{quote(ghsa_id)}"


# ---------------------------------------------------------------------------
# 5. npm Registry & Analytics
# ---------------------------------------------------------------------------
NPM_REGISTRY_BASE_URL: str = "https://registry.npmjs.org"
NPM_DOWNLOADS_API_BASE_URL: str = "https://api.npmjs.org/downloads/point/last-week"
NPM_PACKAGE_WEB_URL: str = "https://www.npmjs.com/package"


def npm_package_metadata_url(package_name: str) -> str:
    """Return full package metadata endpoint from npm registry."""
    return f"{NPM_REGISTRY_BASE_URL}/{quote(package_name, safe='@')}"


def npm_package_version_url(package_name: str, version: str) -> str:
    """Return single version metadata from npm registry."""
    return f"{NPM_REGISTRY_BASE_URL}/{quote(package_name, safe='@')}/{quote(version)}"


def npm_search_url() -> str:
    """Return npm package search endpoint."""
    return f"{NPM_REGISTRY_BASE_URL}/-/v1/search"


def npm_downloads_url(package_name: str) -> str:
    """Return weekly download metric endpoint."""
    return f"{NPM_DOWNLOADS_API_BASE_URL}/{quote(package_name, safe='@')}"


def npm_web_url(package_name: str) -> str:
    """Return npmjs.com human package page URL."""
    return f"{NPM_PACKAGE_WEB_URL}/{quote(package_name, safe='@')}"


# ---------------------------------------------------------------------------
# 6. PyPI (Python Package Index) & Telemetry
# ---------------------------------------------------------------------------
PYPI_BASE_URL: str = "https://pypi.org/pypi"
PYPI_PROJECT_WEB_URL: str = "https://pypi.org/project"
PYPISTATS_RECENT_BASE_URL: str = "https://pypistats.org/api/packages"


def pypi_package_json_url(package_name: str) -> str:
    """Return latest release JSON metadata endpoint from PyPI."""
    return f"{PYPI_BASE_URL}/{quote(package_name)}/json"


def pypi_version_json_url(package_name: str, version: str) -> str:
    """Return specific release JSON metadata endpoint from PyPI."""
    return f"{PYPI_BASE_URL}/{quote(package_name)}/{quote(version)}/json"


def pypistats_recent_url(package_name: str) -> str:
    """Return download telemetry from PyPIStats API."""
    return f"{PYPISTATS_RECENT_BASE_URL}/{quote(package_name)}/recent"


def pypi_web_url(package_name: str) -> str:
    """Return pypi.org project overview URL."""
    return f"{PYPI_PROJECT_WEB_URL}/{quote(package_name)}"
