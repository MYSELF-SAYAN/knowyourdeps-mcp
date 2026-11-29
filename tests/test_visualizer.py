"""Unit tests for Mermaid flowchart visualizers (`visualizer.py`)."""

import base64
import json
import re
import zlib

import httpx
import pytest
import respx

from knowyourdeps.models import (
    DependencyOriginsResult,
    FullDependencyMermaidInput,
    GenerateRemediationMermaidInput,
    GenerateVulnerabilityMermaidInput,
    OverrideResolutionsResult,
    PackageOriginInfo,
    PackageOverrideItem,
    PackageScanResult,
    PackageTarget,
    ScanResult,
    UpgradePlan,
    UpgradeStep,
    VulnerabilityRecord,
)
from knowyourdeps.visualizer import (
    generate_full_dependency_mermaid,
    generate_remediation_mermaid,
    generate_vulnerability_mermaid,
)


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


def _decode_mermaid_live_url(url: str) -> dict:
    assert url.startswith("https://mermaid.live/edit#pako:")
    b64_part = url.split("#pako:", 1)[1]
    padded = b64_part + "=" * (-len(b64_part) % 4)
    raw = zlib.decompress(base64.urlsafe_b64decode(padded))
    return json.loads(raw.decode("utf-8"))


@pytest.mark.asyncio
async def test_full_dependency_mermaid_npm_lockfile_hub_and_nested_copy():
    lockfile = {
        "name": "demo-app",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "demo-app", "dependencies": {"express": "^4.18.0", "debug": "^4.3.4"}},
            "node_modules/express": {"version": "4.18.2", "dependencies": {"ms": "^2.0.0", "qs": "6.11.0"}},
            "node_modules/debug": {"version": "4.3.4", "dependencies": {"ms": "2.1.2"}},
            "node_modules/ms": {"version": "2.1.2"},
            "node_modules/qs": {"version": "6.11.2"},
            "node_modules/express/node_modules/qs": {"version": "6.11.0"},
        },
    }
    out = await generate_full_dependency_mermaid(
        FullDependencyMermaidInput(
            lockfile_content=lockfile,
            project_name="Demo App",
            direction="LR",
            group_by="ecosystem",
            output_path=None,
        )
    )
    assert out.diagram_type == "full_dependency_graph"
    assert out.direct_nodes_count == 2
    assert out.transitive_nodes_count >= 2
    assert out.edges_rendered >= 4
    assert out.max_depth_rendered >= 2
    assert out.mermaid_block.startswith("```mermaid\n%%{init:")
    assert "flowchart LR" in out.raw_mermaid
    # Shared hub 'ms' should use hexagon syntax {{...}}
    assert "{{" in out.raw_mermaid
    # Nested node_modules copy should render as a dotted edge
    assert "-.->" in out.raw_mermaid
    assert "nested" in out.raw_mermaid
    # Valid mermaid.live pako round-trip (state.mermaid must be a JSON string)
    decoded = _decode_mermaid_live_url(out.mermaid_live_url)
    assert decoded["code"] == out.raw_mermaid
    assert isinstance(decoded["mermaid"], str)
    assert json.loads(decoded["mermaid"]) == {"theme": "base"}
    assert not re.search(r"<(br|b|span|div)\b", out.raw_mermaid, flags=re.IGNORECASE)


@pytest.mark.asyncio
async def test_full_dependency_mermaid_pypi_uv_lock_and_unlocked_requirements():
    uv_lock = """
version = 1

[[package]]
name = "my-service"
version = "0.1.0"
dependencies = [{ name = "requests" }]

[[package]]
name = "requests"
version = "2.31.0"
dependencies = [{ name = "urllib3" }, { name = "certifi" }]

[[package]]
name = "urllib3"
version = "2.0.7"

[[package]]
name = "certifi"
version = "2024.2.2"
"""
    out = await generate_full_dependency_mermaid(
        FullDependencyMermaidInput(
            lockfile_content=uv_lock,
            project_name="PyService",
            group_by="ecosystem",
            output_path=None,
        )
    )
    assert out.diagram_type == "full_dependency_graph"
    assert "Python (PyPI)" in out.raw_mermaid
    assert "requests@2.31.0" in out.raw_mermaid
    assert "urllib3@2.0.7" in out.raw_mermaid
    assert "certifi@2024.2.2" in out.raw_mermaid

    # Also verify un-locked single package / requirements expansion uses recursive resolver
    with respx.mock() as mock:
        mock.get("https://pypi.org/pypi/flask/3.0.3/json").mock(
            return_value=httpx.Response(
                200,
                json={"info": {"requires_dist": ["werkzeug (>=3.0.0)", "click (>=8.1.3)"]}},
            )
        )
        mock.get("https://pypi.org/pypi/werkzeug/json").mock(
            return_value=httpx.Response(200, json={"releases": {"3.0.3": [{}]}})
        )
        mock.get("https://pypi.org/pypi/werkzeug/3.0.3/json").mock(
            return_value=httpx.Response(
                200,
                json={"info": {"requires_dist": ["markupsafe (>=2.1.1)"]}},
            )
        )
        mock.get("https://pypi.org/pypi/click/json").mock(
            return_value=httpx.Response(200, json={"releases": {"8.1.7": [{}]}})
        )
        mock.get("https://pypi.org/pypi/click/8.1.7/json").mock(
            return_value=httpx.Response(200, json={"info": {"requires_dist": []}})
        )
        mock.get("https://pypi.org/pypi/markupsafe/json").mock(
            return_value=httpx.Response(200, json={"releases": {"2.1.5": [{}]}})
        )
        mock.get("https://pypi.org/pypi/markupsafe/2.1.5/json").mock(
            return_value=httpx.Response(200, json={"info": {"requires_dist": []}})
        )

        async with httpx.AsyncClient() as client:
            out_unlocked = await generate_full_dependency_mermaid(
                FullDependencyMermaidInput(
                    packages=[PackageTarget(name="flask", version="3.0.3", ecosystem="pypi")],
                    project_name="Flask Preview",
                    output_path=None,
                ),
                client=client,
            )
    assert "werkzeug@3.0.3" in out_unlocked.raw_mermaid
    assert "markupsafe@2.1.5" in out_unlocked.raw_mermaid
    assert "click@8.1.7" in out_unlocked.raw_mermaid


@pytest.mark.asyncio
async def test_full_dependency_mermaid_adversarial_safety_cycles_and_truncation():
    # Package named 'end' (Mermaid keyword), scoped '@scope/pkg', '||' constraints, and cycle a <-> b
    lockfile = {
        "name": "adversarial",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "adversarial", "dependencies": {"end": "^1.0.0 || ^2.0.0", "@scope/pkg": "^1.0.0", "a": "1.0.0"}},
            "node_modules/end": {"version": "2.0.0"},
            "node_modules/@scope/pkg": {"version": "1.0.0", "dependencies": {"c": "1.0.0"}},
            "node_modules/a": {"version": "1.0.0", "dependencies": {"b": "1.0.0"}},
            "node_modules/b": {"version": "1.0.0", "dependencies": {"a": "1.0.0"}},
            "node_modules/c": {"version": "1.0.0"},
        },
    }
    out = await generate_full_dependency_mermaid(
        FullDependencyMermaidInput(
            lockfile_content=lockfile,
            project_name="Edge Cases",
            max_nodes=10,
            output_path=None,
        )
    )
    # No bare 'end' node ID (must be prefixed with pkg_npm_...)
    assert "pkg_npm_end" in out.raw_mermaid
    # '||' in constraint must be sanitized so it doesn't break Mermaid edge label delimiters
    assert "||" not in out.raw_mermaid
    assert " or " in out.raw_mermaid
    # Cycle back-edge rendered as dotted edge
    assert "cycle" in out.raw_mermaid
    assert not re.search(r"<(br|b|span|div)\b", out.raw_mermaid, flags=re.IGNORECASE)

    # Test max_nodes truncation
    big_lock = {
        "name": "big",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "big", "dependencies": {f"pkg-{i}": "1.0.0" for i in range(15)}},
            **{f"node_modules/pkg-{i}": {"version": "1.0.0"} for i in range(15)},
        },
    }
    out_trunc = await generate_full_dependency_mermaid(
        FullDependencyMermaidInput(lockfile_content=big_lock, max_nodes=10, output_path=None)
    )
    assert out_trunc.truncated_count > 0
    assert "more transitive dependencies omitted" in out_trunc.raw_mermaid


@pytest.mark.asyncio
async def test_full_dependency_mermaid_layer_grouping_and_cve_overlay():
    lockfile = {
        "name": "layered",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "layered", "dependencies": {"axios": "1.6.0"}},
            "node_modules/axios": {"version": "1.6.0", "dependencies": {"follow-redirects": "1.15.4"}},
            "node_modules/follow-redirects": {"version": "1.15.4"},
        },
    }
    scan = ScanResult(
        scan_timestamp="2026-11-29T00:00:00Z",
        total_packages_scanned=2,
        total_vulnerabilities=1,
        critical_count=1,
        high_count=0,
        medium_count=0,
        low_count=0,
        packages=[
            PackageScanResult(
                name="follow-redirects",
                version="1.15.4",
                ecosystem="npm",
                status="vulnerable",
                vulnerabilities=[
                    VulnerabilityRecord(
                        id="CVE-2024-28849",
                        severity="CRITICAL",
                        title="Improper handling",
                        affects_installed_version=True,
                    )
                ],
            )
        ],
        clean_packages=["axios"],
        vulnerable_packages=["follow-redirects"],
    )
    out = await generate_full_dependency_mermaid(
        FullDependencyMermaidInput(
            lockfile_content=lockfile,
            scan_result=scan,
            group_by="layer",
            direction="TD",
            output_path=None,
        )
    )
    assert "flowchart TD" in out.raw_mermaid
    assert "Direct Dependencies" in out.raw_mermaid
    assert "Transitive" in out.raw_mermaid
    assert "1 CRITICAL" in out.raw_mermaid
    assert "vulnCrit" in out.raw_mermaid


@pytest.mark.asyncio
async def test_full_dependency_mermaid_writes_output_path(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    lockfile = {
        "name": "save-test",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "save-test", "dependencies": {"express": "4.21.1"}},
            "node_modules/express": {"version": "4.21.1"},
        },
    }
    # Default output_path should save to output/dependency-graph.mmd
    out_default = await generate_full_dependency_mermaid(
        FullDependencyMermaidInput(
            lockfile_content=lockfile,
            project_name="Save Test",
        )
    )
    default_mmd = tmp_path / "output" / "dependency-graph.mmd"
    assert out_default.file_path == "output\\dependency-graph.mmd" or out_default.file_path == "output/dependency-graph.mmd"
    assert default_mmd.exists()
    assert default_mmd.read_text(encoding="utf-8").strip() == out_default.raw_mermaid

    md_path = tmp_path / "output" / "dependency-graph.md"
    out_md = await generate_full_dependency_mermaid(
        FullDependencyMermaidInput(
            lockfile_content=lockfile,
            project_name="Save Test",
            output_path=str(md_path),
        )
    )
    assert out_md.file_path == str(md_path)
    md_text = md_path.read_text(encoding="utf-8")
    assert "# Save Test Dependency Graph" in md_text
    assert out_md.mermaid_block in md_text
    assert out_md.mermaid_live_url in md_text
