"""Unit tests for Mermaid flowchart visualizers (`visualizer.py`)."""

import re

import pytest

from knowyourdeps.models import (
    DependencyOriginsResult,
    GenerateRemediationMermaidInput,
    GenerateVulnerabilityMermaidInput,
    OverrideResolutionsResult,
    PackageOriginInfo,
    PackageOverrideItem,
    PackageScanResult,
    ScanResult,
    UpgradePlan,
    UpgradeStep,
    VulnerabilityRecord,
)
from knowyourdeps.visualizer import generate_remediation_mermaid, generate_vulnerability_mermaid


def _polyglot_scan_and_origins() -> tuple[ScanResult, DependencyOriginsResult]:
    pkgs = [
        PackageScanResult(
            name="axios",
            version="1.6.0",
            ecosystem="npm",
            status="vulnerable",
            vulnerabilities=[VulnerabilityRecord(id="CVE-1", severity="CRITICAL", title="c", affects_installed_version=True)],
        ),
        PackageScanResult(
            name="express",
            version="4.18.2",
            ecosystem="npm",
            status="vulnerable",
            vulnerabilities=[VulnerabilityRecord(id="CVE-2", severity="HIGH", title="h", affects_installed_version=True)],
        ),
        PackageScanResult(
            name="qs",
            version="6.11.0",
            ecosystem="npm",
            status="vulnerable",
            vulnerabilities=[VulnerabilityRecord(id="CVE-3", severity="HIGH", title="h", affects_installed_version=True)],
        ),
        PackageScanResult(
            name="urllib3",
            version="1.26.4",
            ecosystem="pypi",
            status="vulnerable",
            vulnerabilities=[VulnerabilityRecord(id="CVE-4", severity="MEDIUM", title="m", affects_installed_version=True)],
        ),
        PackageScanResult(name="clsx", version="2.1.1", ecosystem="npm", status="safe"),
    ]
    scan = ScanResult(
        scan_timestamp="2026-11-29T00:00:00Z",
        total_packages_scanned=5,
        total_vulnerabilities=4,
        critical_count=1,
        high_count=2,
        medium_count=1,
        low_count=0,
        packages=pkgs,
        clean_packages=["clsx"],
        vulnerable_packages=["axios", "express", "qs", "urllib3"],
    )
    origins = DependencyOriginsResult(
        total_analyzed=5,
        direct_count=4,
        transitive_count=1,
        origins=[
            PackageOriginInfo(package="axios", version="1.6.0", ecosystem="npm", is_direct=True, dependency_group="direct"),
            PackageOriginInfo(package="express", version="4.18.2", ecosystem="npm", is_direct=True, dependency_group="direct"),
            PackageOriginInfo(
                package="qs",
                version="6.11.0",
                ecosystem="npm",
                is_direct=False,
                dependency_group="transitive-dependency",
                direct_parents=["express"],
                dependency_chains=["express@4.18.2 -> qs@6.11.0"],
            ),
            PackageOriginInfo(package="urllib3", version="1.26.4", ecosystem="pypi", is_direct=True, dependency_group="direct"),
            PackageOriginInfo(package="clsx", version="2.1.1", ecosystem="npm", is_direct=True, dependency_group="direct"),
        ],
    )
    return scan, origins


@pytest.mark.asyncio
async def test_vulnerability_mermaid_valid_syntax_and_no_html():
    scan, origins = _polyglot_scan_and_origins()
    out = await generate_vulnerability_mermaid(
        GenerateVulnerabilityMermaidInput(scan_result=scan, dependency_origins=origins)
    )
    assert out.diagram_type == "vulnerability_tree"
    assert out.mermaid_block.startswith("```mermaid\nflowchart LR")
    assert out.mermaid_block.endswith("\n```")
    # Ensure no raw HTML tags inside Mermaid labels
    assert not re.search(r"<(br|b|i|span|div|strong)\b", out.raw_mermaid, flags=re.IGNORECASE)
    # Quoted labels for special characters (@, parentheses)
    assert '["axios@1.6.0 (CRITICAL, 1 CVE)"]' in out.raw_mermaid
    assert "pkg_npm_express --> pkg_npm_qs" in out.raw_mermaid
    assert out.truncated_count == 0


@pytest.mark.asyncio
async def test_vulnerability_mermaid_truncation_cap():
    pkgs = [
        PackageScanResult(
            name=f"pkg-{i}",
            version="1.0.0",
            ecosystem="npm",
            status="vulnerable" if i < 6 else "safe",
            vulnerabilities=(
                [VulnerabilityRecord(id=f"CVE-{i}", severity="HIGH", title="t", affects_installed_version=True)]
                if i < 6
                else []
            ),
        )
        for i in range(15)
    ]
    scan = ScanResult(
        scan_timestamp="2026-11-29T00:00:00Z",
        total_packages_scanned=15,
        total_vulnerabilities=6,
        critical_count=0,
        high_count=6,
        medium_count=0,
        low_count=0,
        packages=pkgs,
        clean_packages=[p.name for p in pkgs[6:]],
        vulnerable_packages=[p.name for p in pkgs[:6]],
    )
    out = await generate_vulnerability_mermaid(
        GenerateVulnerabilityMermaidInput(scan_result=scan, max_nodes=8)
    )
    assert out.truncated_count > 0
    assert "more packages (see CSV)" in out.raw_mermaid


def test_remediation_mermaid_steps_and_clean_state():
    scan, origins = _polyglot_scan_and_origins()
    plan = UpgradePlan(
        strategy="conservative",
        total_steps=3,
        total_cves_fixed=3,
        risk_level="medium",
        steps=[
            UpgradeStep(
                order=1,
                package="axios",
                ecosystem="npm",
                from_version="1.6.0",
                to_version="1.21.0",
                reason="Fix",
                upgrade_command="npm install axios@1.21.0",
                rollback_command="npm install axios@1.6.0",
                cves_fixed=["CVE-1"],
                is_direct=True,
            ),
            UpgradeStep(
                order=2,
                package="qs",
                ecosystem="npm",
                from_version="6.11.0",
                to_version="6.14.1",
                reason="Via express",
                upgrade_command="npm install qs@6.14.1",
                rollback_command="npm install qs@6.11.0",
                cves_fixed=["CVE-3"],
                is_direct=False,
                parent_packages=["express"],
            ),
            UpgradeStep(
                order=3,
                package="urllib3",
                ecosystem="pypi",
                from_version="1.26.4",
                to_version="2.2.2",
                reason="Major bump",
                upgrade_command="pip install --upgrade urllib3==2.2.2",
                rollback_command="pip install urllib3==1.26.4",
                cves_fixed=["CVE-4"],
                breaking_changes=True,
                is_direct=True,
            ),
        ],
    )
    overrides = OverrideResolutionsResult(
        items=[PackageOverrideItem(package="qs", ecosystem="npm", current_version="6.11.0", target_version="6.14.1")]
    )
    out = generate_remediation_mermaid(
        GenerateRemediationMermaidInput(
            scan_result=scan,
            upgrade_plan=plan,
            dependency_origins=origins,
            override_resolutions=overrides,
        )
    )
    assert out.diagram_type == "remediation_flow"
    assert out.mermaid_block.startswith("```mermaid\nflowchart TD")
    assert "Safe Non-Breaking Upgrades" in out.raw_mermaid
    assert "Heal Sub-Trees via express" in out.raw_mermaid
    assert "Review Major Bumps or Alternatives" in out.raw_mermaid
    assert not re.search(r"<(br|b|span|div)\b", out.raw_mermaid, flags=re.IGNORECASE)
