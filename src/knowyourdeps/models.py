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
    is_direct: bool | None = Field(
        None,
        description="Whether declared directly by project manifest (None if unknown until origin analysis)",
    )
    parent_packages: list[str] = Field(
        default_factory=list,
        description="Direct root packages pulling this transitive dependency",
    )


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
    is_direct: bool | None = Field(
        None,
        description="Whether declared directly in the project manifest (True) or pulled transitively (False)",
    )
    parent_packages: list[str] = Field(
        default_factory=list,
        description="Direct root packages pulling this transitive package",
    )


class UnresolvablePackage(BaseModel):
    package: str
    current_version: str
    ecosystem: Ecosystem = "npm"
    reason: str
    suggestion: str
    alternatives: list[AlternativePackage] = Field(default_factory=list)
    is_direct: bool | None = Field(
        None,
        description="Whether declared directly in the project manifest (True) or pulled transitively (False)",
    )
    parent_packages: list[str] = Field(
        default_factory=list,
        description="Direct root packages that constrain or pull this package",
    )
    blocking_reason_summary: str = Field(
        "",
        description="Short plain-English blocker summary (max 1 line) for report tables and junior devs",
    )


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
# Dependency Origins, Lockfile Overrides & Mermaid Visualizers (v2 Tools)
# ---------------------------------------------------------------------------
class DependencyOriginsInput(BaseModel):
    scan_result: ScanResult | None = Field(
        None,
        description="Optional ScanResult whose packages should be traced back to root dependencies",
    )
    lockfile_content: JsonContent | list[str] | None = Field(
        None,
        description="Raw text, line list, or parsed JSON of package-lock.json, yarn.lock, pnpm-lock.yaml, uv.lock, or poetry.lock",
    )
    manifest_content: JsonContent | list[str] | None = Field(
        None,
        description="Raw text, line list, or parsed JSON of package.json, requirements.txt, or pyproject.toml",
    )
    vulnerable_only: bool = Field(
        False,
        description="If True and scan_result is provided, only return origin records for vulnerable packages",
    )


class PackageOriginInfo(BaseModel):
    package: str
    version: str = ""
    ecosystem: Ecosystem = "npm"
    is_direct: bool = False
    is_dev: bool = False
    dependency_group: Literal["direct", "dev", "transitive-dependency", "transitive-dev", "unknown"] = "unknown"
    direct_parents: list[str] = Field(default_factory=list)
    dependency_chains: list[str] = Field(default_factory=list)
    resolved_via_parent: bool = False


class DependencyOriginsResult(BaseModel):
    total_analyzed: int = 0
    direct_count: int = 0
    transitive_count: int = 0
    origins: list[PackageOriginInfo] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class GenerateOverridesInput(BaseModel):
    scan_result: ScanResult
    upgrade_plan: UpgradePlan | None = Field(
        None,
        description="Optional UpgradePlan identifying remaining pinned or unresolvable transitive packages",
    )
    dependency_origins: DependencyOriginsResult | None = Field(
        None,
        description="Optional precomputed DependencyOriginsResult from analyze_dependency_origins",
    )
    lockfile_content: JsonContent | list[str] | None = Field(
        None,
        description="Optional lockfile content to resolve parent chains",
    )
    manifest_content: JsonContent | list[str] | None = Field(
        None,
        description="Optional manifest content to distinguish direct vs transitive packages",
    )


class PackageOverrideItem(BaseModel):
    package: str
    ecosystem: Ecosystem = "npm"
    current_version: str
    target_version: str | None = None
    is_direct: bool = False
    parent_packages: list[str] = Field(default_factory=list)
    override_mechanism: Literal[
        "npm_overrides",
        "yarn_resolutions",
        "pnpm_overrides",
        "pip_constraints",
        "uv_constraints",
        "manual_review",
    ] = "npm_overrides"
    caveat: str = ""


class OverrideResolutionsResult(BaseModel):
    ecosystem_targets: list[Ecosystem] = Field(default_factory=list)
    items: list[PackageOverrideItem] = Field(default_factory=list)
    npm_overrides: dict[str, str] = Field(default_factory=dict)
    yarn_resolutions: dict[str, str] = Field(default_factory=dict)
    pnpm_overrides: dict[str, str] = Field(default_factory=dict)
    pypi_constraints: list[str] = Field(default_factory=list)
    uv_constraint_dependencies: list[str] = Field(default_factory=list)
    npm_snippet: str = ""
    pypi_snippet: str = ""
    caveats: list[str] = Field(default_factory=list)


class GenerateVulnerabilityMermaidInput(BaseModel):
    scan_result: ScanResult
    upgrade_plan: UpgradePlan | None = Field(
        None,
        description="Optional UpgradePlan for annotating recommended safe target versions",
    )
    dependency_origins: DependencyOriginsResult | None = Field(
        None,
        description="Optional precomputed DependencyOriginsResult from analyze_dependency_origins",
    )
    lockfile_content: JsonContent | list[str] | None = Field(
        None,
        description="Optional lockfile content if dependency_origins was omitted",
    )
    manifest_content: JsonContent | list[str] | None = Field(
        None,
        description="Optional manifest content if dependency_origins was omitted",
    )
    include_clean_direct: bool = Field(
        True,
        description="Include clean direct dependencies in the visual supply-chain overview",
    )
    max_nodes: int = Field(
        28,
        ge=5,
        le=80,
        description="Maximum graph nodes before collapsing lower-severity leaves for readability",
    )
    direction: Literal["LR", "TD"] = Field(
        "LR",
        description="Mermaid flowchart direction ('LR' or 'TD')",
    )


class GenerateRemediationMermaidInput(BaseModel):
    scan_result: ScanResult
    upgrade_plan: UpgradePlan | None = Field(
        None,
        description="Simulated multi-package UpgradePlan returned by get_upgrade_plan",
    )
    dependency_origins: DependencyOriginsResult | None = Field(
        None,
        description="Optional precomputed DependencyOriginsResult from analyze_dependency_origins",
    )
    override_resolutions: OverrideResolutionsResult | None = Field(
        None,
        description="Optional OverrideResolutionsResult from generate_override_resolutions",
    )
    direction: Literal["TD", "LR"] = Field(
        "TD",
        description="Mermaid flowchart direction ('TD' or 'LR')",
    )


class MermaidDiagramOutput(BaseModel):
    diagram_type: Literal["vulnerability_tree", "remediation_flow", "install_preview", "full_dependency_graph"]
    raw_mermaid: str
    mermaid_block: str
    nodes_rendered: int = 0
    truncated_count: int = 0
    steps_count: int = 0
    edges_rendered: int = 0
    max_depth_rendered: int = 0
    mermaid_live_url: str | None = None
    direct_nodes_count: int = 0
    transitive_nodes_count: int = 0
    file_path: str | None = None


class FullDependencyMermaidInput(BaseModel):
    packages: list[PackageTarget] | None = Field(
        None,
        description="Optional list of packages (or single package@version) to expand and visualize",
    )
    lockfile_content: JsonContent | list[str] | None = Field(
        None,
        description="Optional lockfile content (package-lock.json, yarn.lock, pnpm-lock.yaml, uv.lock, poetry.lock)",
    )
    manifest_content: JsonContent | list[str] | None = Field(
        None,
        description="Optional manifest content (package.json, requirements.txt, pyproject.toml)",
    )
    scan_result: ScanResult | None = Field(
        None,
        description="Optional ScanResult to overlay CVE counts and severity colors onto graph nodes",
    )
    project_name: str = Field("Your Project", description="Root node title in the diagram")
    direction: Literal["LR", "TD"] = Field("LR", description="Mermaid flowchart direction ('LR' or 'TD')")
    group_by: Literal["ecosystem", "layer", "none"] = Field(
        "ecosystem",
        description="Subgraph grouping strategy: 'ecosystem' (npm vs PyPI), 'layer' (Direct vs Transitive), or 'none'",
    )
    theme: Literal["base", "default", "dark", "forest", "neutral"] = Field(
        "base",
        description="Mermaid %%{init}%% visual theme supported across Mermaid Live, GitHub, and VS Code",
    )
    include_dev: bool = Field(True, description="Include devDependencies / dev dependency groups")
    show_edge_constraints: bool = Field(
        True,
        description="Render semver/PEP 440 version constraints as quoted labels on dependency arrows",
    )
    max_depth: int = Field(6, ge=1, le=10, description="Maximum recursive traversal depth (1-10)")
    max_nodes: int = Field(
        150,
        ge=10,
        le=500,
        description="Maximum nodes to render before summarizing deeper leaves (10-500)",
    )
    output_path: str | None = Field(
        "output/dependency-graph.mmd",
        description="File path (e.g. 'output/dependency-graph.mmd' or 'output/dependency-graph.md') to save the diagram (pass null/empty to skip writing)",
    )


# ---------------------------------------------------------------------------
# Pre-Install Dependency Prediction & Dry-Run Impact Analysis (Tool 18)
# ---------------------------------------------------------------------------
InstallPlacement = Literal[
    "target",
    "new_hoisted",
    "new_shared",
    "reused_existing",
    "upgraded_existing",
    "nested_duplicate",
    "peer_auto_install",
    "peer_conflict",
    "resolution_conflict",
]


class PreviewInstallInput(BaseModel):
    package_name: str = Field(..., description="Candidate package name to install")
    target_version: str | None = Field(
        None,
        description="Desired version or constraint range (e.g. '5.0.0', '^4.21.0', '>=2.0'); defaults to latest compatible stable",
    )
    ecosystem: Ecosystem = Field("npm", description="Target package ecosystem: 'npm' or 'pypi'")
    installed_packages: list[PackageTarget] | None = Field(
        None, description="Optional list of currently installed packages in the project"
    )
    lockfile_content: JsonContent | list[str] | None = Field(
        None,
        description="Optional lockfile content (package-lock.json, yarn.lock, pnpm-lock.yaml, uv.lock, poetry.lock)",
    )
    manifest_content: JsonContent | list[str] | None = Field(
        None,
        description="Optional manifest content (package.json, requirements.txt, pyproject.toml)",
    )
    extras: list[str] = Field(
        default_factory=list,
        description="Optional Python extras to include (e.g. ['standard', 'async'])",
    )
    python_version: str | None = Field(
        None,
        description="Optional target Python version for PEP 508 marker evaluation (e.g. '3.12')",
    )
    platform: str | None = Field(
        None,
        description="Optional target sys_platform for PEP 508 markers (e.g. 'linux', 'win32', 'darwin')",
    )
    max_depth: int = Field(5, ge=1, le=10, description="Maximum recursive dependency depth to resolve (1-10)")
    scan_cves: bool = Field(True, description="Whether to check predicted new/updated packages for OSV CVEs")
    include_mermaid: bool = Field(True, description="Whether to generate a Mermaid flowchart of predicted installs")


class PredictedDependencyNode(BaseModel):
    name: str
    resolved_version: str | None = None
    constraint: str = "*"
    depth: int = 0
    ecosystem: Ecosystem = "npm"
    dep_type: str = "dependencies"
    placement: InstallPlacement = "new_shared"
    pulled_by: list[str] = Field(default_factory=list)
    conflicts_with: list[str] = Field(default_factory=list)
    cve_count: int = 0
    cve_ids: list[str] = Field(default_factory=list)
    notes: str = ""


class ExistingPackageImpact(BaseModel):
    package: str
    installed_version: str
    new_version: str | None = None
    ecosystem: Ecosystem = "npm"
    impact_type: Literal["reused", "upgraded", "nested_duplicate", "peer_conflict", "version_conflict"]
    reason: str


class InstallConflict(BaseModel):
    package: str
    ecosystem: Ecosystem = "npm"
    conflict_type: Literal[
        "peer_dependency_mismatch",
        "pypi_resolution_conflict",
        "npm_nested_duplication",
        "manifest_pin_conflict",
        "engine_mismatch",
    ]
    required_by_new: str
    constraint_new: str
    conflicting_existing: str
    constraint_existing: str
    explanation: str
    resolution_hint: str
    blocking: bool = True


class InstallPreviewResult(BaseModel):
    package: str
    requested_spec: str
    resolved_version: str | None = None
    ecosystem: Ecosystem = "npm"
    already_installed_version: str | None = None
    install_verdict: Literal[
        "SAFE_TO_INSTALL",
        "CAUTION_UPDATES_OR_DUPLICATES",
        "RISKY_CVES_DETECTED",
        "CONFLICT_BLOCKED",
    ] = "SAFE_TO_INSTALL"
    summary: str = ""
    total_new_packages: int = 0
    total_reused_packages: int = 0
    total_upgraded_packages: int = 0
    total_nested_duplicates: int = 0
    total_conflicts: int = 0
    total_predicted_cves: int = 0
    max_depth_reached: int = 0
    truncated_count: int = 0
    predicted_dependencies: list[PredictedDependencyNode] = Field(default_factory=list)
    existing_impact: list[ExistingPackageImpact] = Field(default_factory=list)
    conflicts: list[InstallConflict] = Field(default_factory=list)
    skipped_by_markers_or_optional: list[str] = Field(default_factory=list)
    dependency_chains: list[str] = Field(default_factory=list)
    mermaid_diagram: MermaidDiagramOutput | None = None
    warnings: list[str] = Field(default_factory=list)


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
    dependency_origins: DependencyOriginsResult | None = Field(
        None,
        description="Optional DependencyOriginsResult from analyze_dependency_origins",
    )
    mermaid_diagram: MermaidDiagramOutput | str | None = Field(
        None,
        description="Optional MermaidDiagramOutput (or raw Mermaid string) from generate_vulnerability_mermaid",
    )
    lockfile_content: JsonContent | list[str] | None = Field(
        None,
        description="Optional lockfile content used as fallback if dependency_origins was omitted",
    )
    manifest_content: JsonContent | list[str] | None = Field(
        None,
        description="Optional manifest content used as fallback if dependency_origins was omitted",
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
    dependency_origins: DependencyOriginsResult | None = Field(
        None,
        description="Optional DependencyOriginsResult from analyze_dependency_origins",
    )
    override_resolutions: OverrideResolutionsResult | None = Field(
        None,
        description="Optional OverrideResolutionsResult from generate_override_resolutions",
    )
    mermaid_diagram: MermaidDiagramOutput | str | None = Field(
        None,
        description="Optional MermaidDiagramOutput (or raw Mermaid string) from generate_remediation_mermaid",
    )
    lockfile_content: JsonContent | list[str] | None = Field(
        None,
        description="Optional lockfile content used as fallback if dependency_origins/overrides were omitted",
    )
    manifest_content: JsonContent | list[str] | None = Field(
        None,
        description="Optional manifest content used as fallback if dependency_origins/overrides were omitted",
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
    dependency_origins: DependencyOriginsResult | None = Field(
        None,
        description="Optional DependencyOriginsResult from analyze_dependency_origins to tag direct vs transitive rows",
    )
    output_path: str | None = Field(None, description="Optional path to write the CSV report")
    include_clean_packages: bool = Field(
        True, description="Whether to include clean packages (0 CVEs) in the CSV dataset"
    )


class ReportOutput(BaseModel):
    content: str
    file_path: str | None = None
    bytes_written: int | None = None
