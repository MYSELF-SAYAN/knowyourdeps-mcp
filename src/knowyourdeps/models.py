"""Pydantic schemas and typed definitions for the KnowYourDeps MCP server."""

from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator

Ecosystem = Literal["npm", "pypi"]
SeverityLevel = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
PackageStatus = Literal["safe", "vulnerable", "unavailable"]
JsonContent = str | dict[str, Any]
RequirementsContent = str | list[str]


# ---------------------------------------------------------------------------
# Parsed Dependencies
# ---------------------------------------------------------------------------
class ParsedDependency(BaseModel):
    name: str = Field(..., description="Package name")
    constraint: str = Field(..., description="Version range or constraint expression")
    pinned_version: str | None = Field(None, description="Exact resolved version if known or pinned")
    ecosystem: Ecosystem = Field("npm", description="Package ecosystem: npm or pypi")
    group: str = Field(
        "dependencies",
        description="Dependency category: dependencies, devDependencies, etc.",
    )
    extras: list[str] = Field(default_factory=list, description="Python extras (e.g. ['async'])")
    line_number: int | None = Field(None, description="Source line number in manifest")
    is_dev: bool = Field(False, description="Whether this is a development-only dependency")


class _BaseManifestInput(BaseModel):
    """Shared validation for manifest parsing inputs supporting inline content or local paths."""

    file_path: str | None = Field(
        None,
        description="Local file path (works for local stdio servers; pass 'content' when calling remote MCP servers)",
    )

    @model_validator(mode="after")
    def require_at_least_one(self) -> "_BaseManifestInput":
        content = getattr(self, "content", None)
        if content is None and not self.file_path:
            raise ValueError("Either 'content' or 'file_path' must be provided.")
        return self


class ParseRequirementsInput(_BaseManifestInput):
    content: RequirementsContent | None = Field(
        None,
        description="Raw text content (or line list) of requirements.txt",
    )


class ParsePackageJsonInput(_BaseManifestInput):
    content: JsonContent | None = Field(
        None,
        description="Raw JSON string or parsed JSON object of package.json",
    )
    include_dev: bool = Field(True, description="Whether to include devDependencies")


class ParseLockFileInput(_BaseManifestInput):
    content: JsonContent | None = Field(
        None,
        description="Raw JSON string or parsed JSON object of package-lock.json",
    )
    max_depth: int = Field(-1, description="Maximum dependency depth to traverse (-1 for unlimited)")


class ParseManifestInput(_BaseManifestInput):
    content: JsonContent | list[str] | None = Field(
        None,
        description="Raw manifest text, line list, or parsed JSON object",
    )
    filename: str | None = Field(
        None,
        description="Optional filename hint (e.g. 'requirements.txt', 'pyproject.toml', 'package.json', 'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'uv.lock', 'poetry.lock')",
    )
    ecosystem: Ecosystem | None = Field(None, description="Optional ecosystem hint ('npm' or 'pypi')")
    include_dev: bool = Field(True, description="Whether to include development dependencies")
    max_depth: int = Field(-1, description="Maximum dependency depth to traverse (-1 for unlimited)")


class ParseResult(BaseModel):
    dependencies: list[ParsedDependency] = Field(default_factory=list)
    total_count: int = Field(0)
    warnings: list[str] = Field(default_factory=list)
    project_name: str | None = None
    project_version: str | None = None
    lockfile_version: int | None = None
    groups: dict[str, int] = Field(default_factory=dict)


# ---------------------------------------------------------------------------
# Vulnerabilities & Advisories
# ---------------------------------------------------------------------------
class SourceUrls(BaseModel):
    osv: str | None = None
    nvd: str | None = None
    github: str | None = None


class VulnerabilityRecord(BaseModel):
    id: str = Field(..., description="Primary advisory identifier (e.g. GHSA-xxx or CVE-xxx)")
    aliases: list[str] = Field(default_factory=list, description="Associated CVE or GHSA aliases")
    cve_id: str | None = Field(None, description="Primary CVE ID if resolved")
    ghsa_id: str | None = Field(None, description="Primary GHSA ID if resolved")
    severity: SeverityLevel = Field("UNKNOWN", description="Calculated severity")
    cvss_score: float | None = Field(None, description="CVSS base score (0.0 - 10.0)")
    cvss_vector: str | None = Field(None, description="CVSS vector string")
    cwe: str | None = Field(None, description="CWE classification identifier (e.g. CWE-79)")
    title: str = Field(..., description="Advisory headline summary")
    summary: str = Field("", description="Detailed explanation or abstract")
    details: str | None = None
    affected_range: str = Field("All prior versions", description="String representation of vulnerable versions")
    fixed_version: str | None = Field(None, description="First patched version that resolves this")
    published_at: str = Field("", description="Publication or disclosure date")
    affects_installed_version: bool = Field(False, description="Whether currently checked version is in affected range")
    source_urls: SourceUrls = Field(default_factory=SourceUrls)
    component: str | None = None
    component_type: Literal["direct", "parent-ecosystem", "dependency"] = "direct"


class PackageTarget(BaseModel):
    name: str = Field(..., description="Package name")
    version: str = Field(..., description="Package version to check")
    ecosystem: Ecosystem = Field("npm", description="Package ecosystem: npm or pypi")
    group: str = Field(
        "dependencies",
        description="Dependency group: dependencies, devDependencies, etc.",
    )


class PackageScanResult(BaseModel):
    name: str
    version: str
    ecosystem: Ecosystem
    group: str = "dependencies"
    status: PackageStatus
    vulnerabilities: list[VulnerabilityRecord] = Field(default_factory=list)


class ScanInput(BaseModel):
    packages: list[PackageTarget] = Field(..., description="List of package targets with versions")
    include_transitive: bool = Field(False, description="Whether to inspect direct dependencies of targets")
    severity_threshold: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "ALL"] = Field(
        "ALL", description="Minimum severity to include"
    )


class ScanResult(BaseModel):
    scan_timestamp: str
    total_packages_scanned: int
    total_vulnerabilities: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    sources_queried: list[str] = Field(default_factory=list)
    packages: list[PackageScanResult] = Field(default_factory=list)
    clean_packages: list[str] = Field(default_factory=list)
    vulnerable_packages: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Alternatives & Fix Guidance
# ---------------------------------------------------------------------------
class AlternativePackage(BaseModel):
    name: str
    version: str
    ecosystem: Ecosystem
    weekly_downloads: int = 0
    license: str | None = None
    security_status: Literal["safe", "vulnerable", "unknown"] = "unknown"
    known_cves: int = 0
    reason: str = ""


class SuggestAlternativesInput(BaseModel):
    name: str = Field(..., description="Target package name")
    ecosystem: Ecosystem = Field("npm", description="Ecosystem: npm or pypi")
    limit: int = Field(5, ge=1, le=20, description="Max recommendations to return")


class FixGuidanceInput(BaseModel):
    package_name: str
    current_version: str
    ecosystem: Ecosystem
    vulnerability_id: str


class FixGuidance(BaseModel):
    vulnerability_id: str
    package: str
    current_version: str
    fixed_version: str | None = None
    upgrade_command: str
    breaking_changes: bool = False
    steps: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Report Generation
# ---------------------------------------------------------------------------
class ReportMdInput(BaseModel):
    scan_result: ScanResult
    output_path: str | None = Field(None, description="Optional path to write the markdown report")
    project_name: str = Field("Project", description="Project title for header")
    include_alternatives: bool = Field(True, description="Whether to fetch and attach alternative suggestions")
    include_clean_packages: bool = Field(
        True, description="Whether to include clean packages (0 CVEs) in the detailed report"
    )


class ReportCsvInput(BaseModel):
    scan_result: ScanResult
    output_path: str | None = Field(None, description="Optional path to write the CSV report")
    include_clean_packages: bool = Field(
        True, description="Whether to include clean packages (0 CVEs) in the CSV dataset"
    )


class ReportOutput(BaseModel):
    content: str
    file_path: str | None = None
    bytes_written: int | None = None
