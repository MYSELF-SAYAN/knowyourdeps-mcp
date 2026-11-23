"""External data providers for vulnerability intelligence, package metadata, and scoring."""

from knowyourdeps.providers.deps_dev import (
    query_deps_dev_advisory,
    query_deps_dev_version,
)
from knowyourdeps.providers.github import get_github_security_advisories
from knowyourdeps.providers.npm import get_npm_metadata, search_npm_alternatives
from knowyourdeps.providers.nvd import enrich_cve_with_nvd
from knowyourdeps.providers.osv import query_osv_vulnerabilities, query_single_cve
from knowyourdeps.providers.pypi import get_pypi_metadata, search_pypi_alternatives

__all__ = [
    "enrich_cve_with_nvd",
    "get_github_security_advisories",
    "get_npm_metadata",
    "get_pypi_metadata",
    "query_deps_dev_advisory",
    "query_deps_dev_version",
    "query_osv_vulnerabilities",
    "query_single_cve",
    "search_npm_alternatives",
    "search_pypi_alternatives",
]
