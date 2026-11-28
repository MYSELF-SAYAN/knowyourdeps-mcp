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
    compatible_with_project: bool = True
    incompatibility_reason: str | None = None
    last_published: str | None = None
    engines: dict[str, str] | None = None


class SuggestAlternativesInput(BaseModel):
    name: str = Field(..., description="Target package name")
    ecosystem: Ecosystem = Field("npm", description="Ecosystem: npm or pypi")
    limit: int = Field(5, ge=1, le=20, description="Max recommendations to return")
    installed_packages: list[PackageTarget] | None = Field(
        None, description="Optional installed packages to check project compatibility against"
    )


class FixGuidanceInput(BaseModel):
    package_name: str
    current_version: str
    ecosystem: Ecosystem
    vulnerability_id: str
    installed_packages: list[PackageTarget] | None = Field(
        None, description="Optional installed packages for graph-aware safe upgrade verification"
    )


class FixGuidance(BaseModel):
    vulnerability_id: str
    package: str
    current_version: str
    fixed_version: str | None = None
    upgrade_command: str
    breaking_changes: bool = False
    steps: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    compatibility_notes: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Dependency Resolution, Simulation & Upgrade Planning
# ---------------------------------------------------------------------------
class BrokenConsumer(BaseModel):
    package: str
    current_version: str
    constraint: str
    required_by: str


class NewTransitiveDep(BaseModel):
    name: str
    version: str
    ecosystem: Ecosystem
    has_cves: bool = False
    cve_ids: list[str] = Field(default_factory=list)


class CascadeStep(BaseModel):
    package: str
    from_version: str
    to_version: str | None = None
    reason: str


class SimulationResult(BaseModel):
    package: str
    from_version: str
    to_version: str
    is_safe: bool
    broken_consumers: list[BrokenConsumer] = Field(default_factory=list)
    broken_dependencies: list[BrokenConsumer] = Field(default_factory=list)
    new_transitive_deps: list[NewTransitiveDep] = Field(default_factory=list)
    new_cves_introduced: list[str] = Field(default_factory=list)
    cascading_chain: list[CascadeStep] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class SafeVersionResult(BaseModel):
    package: str
    current_version: str
    ecosystem: Ecosystem = "npm"
    best_safe_version: str | None = None
    is_cve_free: bool = False
    satisfies_all_consumers: bool = False
    breaking_changes: bool = False
    all_cve_free_versions: list[str] = Field(default_factory=list)
    constraint_violations: list[str] = Field(default_factory=list)
    upgrade_command: str = ""
    notes: list[str] = Field(default_factory=list)


class UpgradeStep(BaseModel):
    order: int
    package: str
    ecosystem: Ecosystem = "npm"
    from_version: str
    to_version: str
    reason: str
    upgrade_command: str
    rollback_command: str
    risk: Literal["none", "low", "medium", "high"] = "low"
    cves_fixed: list[str] = Field(default_factory=list)
    breaking_changes: bool = False
    consumers_checked: list[str] = Field(default_factory=list)
    cves_remaining_count: int = 0
    simulation: SimulationResult | None = None
    alternatives: list[AlternativePackage] = Field(default_factory=list)


class UnresolvablePackage(BaseModel):
    package: str
    current_version: str
    ecosystem: Ecosystem = "npm"
    reason: str
    suggestion: str
    alternatives: list[AlternativePackage] = Field(default_factory=list)


class UpgradePlan(BaseModel):
    strategy: str
    total_steps: int
    total_cves_fixed: int
    risk_level: Literal["none", "low", "medium", "high"]
    steps: list[UpgradeStep] = Field(default_factory=list)
    unresolvable: list[UnresolvablePackage] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    combined_upgrade_command: str = ""
    execution_order_note: str = ""


class ResolveSafeUpgradeInput(BaseModel):
    package_name: str
    current_version: str
    ecosystem: Ecosystem = "npm"
    installed_packages: list[PackageTarget] | None = None
    lockfile_content: JsonContent | list[str] | None = None
    manifest_content: JsonContent | list[str] | None = None


class SimulateUpgradeInput(BaseModel):
    package_name: str
    current_version: str
    target_version: str
    ecosystem: Ecosystem = "npm"
    installed_packages: list[PackageTarget] | None = None
    lockfile_content: JsonContent | list[str] | None = None


class UpgradePlanInput(BaseModel):
    scan_result: ScanResult
    lockfile_content: JsonContent | list[str] | None = None
    manifest_content: JsonContent | list[str] | None = None
    strategy: Literal["conservative", "aggressive", "minimal"] = "conservative"


# ---------------------------------------------------------------------------
# Report Generation
# ---------------------------------------------------------------------------
class ReportMdInput(BaseModel):
    scan_result: ScanResult
    upgrade_plan: UpgradePlan | None = Field(
        None,
        description="Optional simulated UpgradePlan from get_upgrade_plan for unified per-package remediation",
    )
    simulations: dict[str, SimulationResult] | None = Field(
        None,
        description="Optional per-package SimulationResult map keyed by package name or eco:name",
    )
    alternatives: dict[str, list[AlternativePackage]] | None = Field(
        None,
        description="Optional per-package AlternativePackage suggestions map",
    )
    output_path: str | None = Field(None, description="Optional path to write the markdown report")
    project_name: str = Field("Project", description="Project title for header")
    include_alternatives: bool = Field(True, description="Whether to attach alternative suggestions")
    include_clean_packages: bool = Field(
        False,
        description="Whether to list clean packages (0 CVEs) in Markdown (default False; ask user before enabling)",
    )


class SuggestedChangesMdInput(BaseModel):
    scan_result: ScanResult
    upgrade_plan: UpgradePlan | None = Field(
        None,
        description="Simulated multi-package UpgradePlan returned by get_upgrade_plan",
    )
    simulations: dict[str, SimulationResult] | None = Field(
        None,
        description="Optional per-package SimulationResult map keyed by package name or eco:name",
    )
    alternatives: dict[str, list[AlternativePackage]] | None = Field(
        None,
        description="Optional per-package AlternativePackage list map",
    )
    output_path: str | None = Field(None, description="Optional path to write output/suggested-changes.md")
    project_name: str = Field("Project", description="Project title for header")
    manifest_files: list[str] = Field(default_factory=list, description="Manifest/lockfile paths audited")


class ReportCsvInput(BaseModel):
    scan_result: ScanResult
    upgrade_plan: UpgradePlan | None = Field(
        None,
        description="Optional UpgradePlan to enrich CSV rows with recommended unified safe version and status",
    )
    output_path: str | None = Field(None, description="Optional path to write the CSV report")
    include_clean_packages: bool = Field(
        True, description="Whether to include clean packages (0 CVEs) in the CSV dataset"
    )


class ReportOutput(BaseModel):
    content: str
    file_path: str | None = None
    bytes_written: int | None = None
