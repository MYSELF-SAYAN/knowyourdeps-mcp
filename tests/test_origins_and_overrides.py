"""Unit tests for dependency origin tracing (`origins.py`) and override/constraint generation (`overrides.py`)."""

import pytest

from knowyourdeps.models import (
    DependencyOriginsInput,
    GenerateOverridesInput,
    PackageScanResult,
    ScanResult,
    UnresolvablePackage,
    UpgradePlan,
    UpgradeStep,
    VulnerabilityRecord,
)
from knowyourdeps.origins import analyze_dependency_origins
from knowyourdeps.overrides import generate_override_resolutions


@pytest.mark.asyncio
async def test_analyze_dependency_origins_npm_lockfile_and_nested_isolation():
    lock_json = {
        "name": "test-app",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "packages": {
            "": {
                "name": "test-app",
                "version": "1.0.0",
                "dependencies": {"express": "^4.18.2", "axios": "1.6.0"},
                "devDependencies": {"clsx": "^2.1.1"},
            },
            "node_modules/axios": {"version": "1.6.0"},
            "node_modules/clsx": {"version": "2.1.1", "dev": True},
            "node_modules/express": {
                "version": "4.18.2",
                "dependencies": {"body-parser": "1.20.1", "qs": "6.11.0"},
            },
            "node_modules/body-parser": {
                "version": "1.20.1",
                "dependencies": {"qs": "6.11.0", "debug": "2.6.9"},
            },
            "node_modules/qs": {"version": "6.11.0"},
            "node_modules/debug": {
                "version": "2.6.9",
                "dependencies": {"ms": "2.0.0"},
            },
            # Nested private ms copy inside debug must not overwrite hoisted ms@2.1.3
            "node_modules/debug/node_modules/ms": {"version": "2.0.0"},
            "node_modules/ms": {"version": "2.1.3"},
        },
    }

    scan = ScanResult(
        scan_timestamp="2026-11-29T00:00:00Z",
        total_packages_scanned=6,
        total_vulnerabilities=2,
        critical_count=0,
        high_count=2,
        medium_count=0,
        low_count=0,
        packages=[
            PackageScanResult(
                name="axios",
                version="1.6.0",
                ecosystem="npm",
                status="vulnerable",
                vulnerabilities=[
                    VulnerabilityRecord(id="CVE-1", severity="HIGH", title="t", affects_installed_version=True)
                ],
            ),
            PackageScanResult(
                name="express",
                version="4.18.2",
                ecosystem="npm",
                status="vulnerable",
                vulnerabilities=[
                    VulnerabilityRecord(id="CVE-2", severity="HIGH", title="t", affects_installed_version=True)
                ],
            ),
            PackageScanResult(name="body-parser", version="1.20.1", ecosystem="npm", status="safe"),
            PackageScanResult(name="qs", version="6.11.0", ecosystem="npm", status="safe"),
            PackageScanResult(name="clsx", version="2.1.1", ecosystem="npm", group="devDependencies", status="safe"),
            PackageScanResult(name="ms", version="2.1.3", ecosystem="npm", status="safe"),
        ],
        clean_packages=["body-parser", "qs", "clsx", "ms"],
        vulnerable_packages=["axios", "express"],
    )

    res = await analyze_dependency_origins(
        DependencyOriginsInput(scan_result=scan, lockfile_content=lock_json, vulnerable_only=False)
    )
    by_name = {o.package: o for o in res.origins}
    assert res.direct_count == 3
    assert res.transitive_count == 3
    assert by_name["axios"].is_direct is True
    assert by_name["clsx"].dependency_group == "dev"
    assert by_name["body-parser"].is_direct is False
    assert by_name["body-parser"].direct_parents == ["express"]
    assert by_name["qs"].is_direct is False
    assert by_name["qs"].dependency_group == "transitive-dependency"
    assert any("express@4.18.2 -> " in ch for ch in by_name["qs"].dependency_chains)
    assert by_name["ms"].version == "2.1.3"


@pytest.mark.asyncio
async def test_analyze_dependency_origins_and_overrides_pypi_uv_lock():
    uv_lock = """
version = 1

[[package]]
name = "my-api"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
    { name = "requests" },
]

[[package]]
name = "requests"
version = "2.28.0"
dependencies = [
    { name = "urllib3" },
]

[[package]]
name = "urllib3"
version = "1.26.4"
"""
    pyproject = """
[project]
name = "my-api"
version = "0.1.0"
dependencies = ["requests==2.28.0"]
"""
    scan = ScanResult(
        scan_timestamp="2026-11-29T00:00:00Z",
        total_packages_scanned=2,
        total_vulnerabilities=1,
        critical_count=0,
        high_count=1,
        medium_count=0,
        low_count=0,
        packages=[
            PackageScanResult(name="requests", version="2.28.0", ecosystem="pypi", status="safe"),
            PackageScanResult(
                name="urllib3",
                version="1.26.4",
                ecosystem="pypi",
                status="vulnerable",
                vulnerabilities=[
                    VulnerabilityRecord(
                        id="CVE-2024-37891",
                        cve_id="CVE-2024-37891",
                        severity="HIGH",
                        title="urllib3 issue",
                        fixed_version="1.26.19",
                        affects_installed_version=True,
                    )
                ],
            ),
        ],
        clean_packages=["requests"],
        vulnerable_packages=["urllib3"],
    )

    origins = await analyze_dependency_origins(
        DependencyOriginsInput(scan_result=scan, lockfile_content=uv_lock, manifest_content=pyproject)
    )
    by_name = {o.package: o for o in origins.origins}
    assert by_name["requests"].is_direct is True
    assert by_name["urllib3"].is_direct is False
    assert by_name["urllib3"].direct_parents == ["requests"]
    assert "requests@2.28.0 -> urllib3@1.26.4" in by_name["urllib3"].dependency_chains

    plan = UpgradePlan(
        strategy="conservative",
        total_steps=0,
        total_cves_fixed=0,
        risk_level="high",
        unresolvable=[
            UnresolvablePackage(
                package="urllib3",
                current_version="1.26.4",
                ecosystem="pypi",
                reason="requests==2.28.0 requires urllib3<1.27",
                suggestion="Apply constraint",
                is_direct=False,
                parent_packages=["requests"],
                blocking_reason_summary="Pinned by requests@2.28.0",
            )
        ],
    )
    overrides = await generate_override_resolutions(
        GenerateOverridesInput(scan_result=scan, upgrade_plan=plan, dependency_origins=origins)
    )
    assert "urllib3>=1.26.19" in overrides.pypi_constraints
    assert "urllib3>=1.26.19" in overrides.uv_constraint_dependencies
    assert "[tool.uv]" in overrides.pypi_snippet
    assert "constraints.txt" in overrides.pypi_snippet

    # When transitive dep IS cleanly fixed via upgrade_plan with 0 remaining CVEs, do not emit redundant overrides
    clean_plan = UpgradePlan(
        strategy="conservative",
        total_steps=1,
        total_cves_fixed=1,
        risk_level="low",
        steps=[
            UpgradeStep(
                order=1,
                package="urllib3",
                ecosystem="pypi",
                from_version="1.26.4",
                to_version="1.26.19",
                reason="Safe patch",
                upgrade_command="pip install --upgrade urllib3==1.26.19",
                rollback_command="pip install urllib3==1.26.4",
                cves_fixed=["CVE-2024-37891"],
                cves_remaining_count=0,
                is_direct=False,
                parent_packages=["requests"],
            )
        ],
    )
    no_override_needed = await generate_override_resolutions(
        GenerateOverridesInput(scan_result=scan, upgrade_plan=clean_plan, dependency_origins=origins)
    )
    assert no_override_needed.items == []
