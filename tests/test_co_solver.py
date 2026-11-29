"""Unit tests for multi-package topological co-solving and upgrade plan generation."""

import json

import httpx
import pytest
import respx

from knowyourdeps.cache import cache
from knowyourdeps.co_solver import generate_upgrade_plan
from knowyourdeps.graph import ROOT_NODE, DependencyGraph
from knowyourdeps.models import PackageScanResult, ScanResult, VulnerabilityRecord


@pytest.fixture(autouse=True)
def _clear_cache():
    cache.clear()


def _make_vuln(vid: str, severity: str = "HIGH") -> VulnerabilityRecord:
    return VulnerabilityRecord(
        id=vid,
        cve_id=vid if vid.startswith("CVE-") else None,
        severity=severity,  # type: ignore[arg-type]
        title=f"Advisory {vid}",
        affects_installed_version=True,
    )


@pytest.mark.asyncio
async def test_co_solver_express_and_body_parser_worked_example():
    with respx.mock() as mock:
        mock.get("https://registry.npmjs.org/express").mock(
            return_value=httpx.Response(200, json={"versions": {"4.17.1": {}, "4.21.1": {}, "5.0.1": {}}})
        )
        mock.get("https://registry.npmjs.org/express/4.21.1").mock(
            return_value=httpx.Response(200, json={"dependencies": {"body-parser": "^1.20.3"}})
        )
        mock.get("https://registry.npmjs.org/body-parser").mock(
            return_value=httpx.Response(200, json={"versions": {"1.19.0": {}, "1.20.3": {}, "2.0.1": {}}})
        )
        mock.get("https://registry.npmjs.org/body-parser/1.20.3").mock(
            return_value=httpx.Response(200, json={"dependencies": {}})
        )

        def osv_batch(request: httpx.Request):
            body = json.loads(request.content)
            vulns_map = {
                ("express", "4.17.1"): [{"id": "CVE-2024-29041"}],
                ("body-parser", "1.19.0"): [{"id": "CVE-2024-45590"}],
            }
            return httpx.Response(
                200,
                json={
                    "results": [
                        {"vulns": vulns_map.get((q["package"]["name"], q["version"]), [])} for q in body["queries"]
                    ]
                },
            )

        mock.post("https://api.osv.dev/v1/querybatch").mock(side_effect=osv_batch)

        g = DependencyGraph()
        g.add_node("express", "4.17.1", "npm")
        g.add_node("body-parser", "1.19.0", "npm")
        g.add_edge(ROOT_NODE, "express", "^4.17.0", "dependencies", "npm")
        g.add_edge("express", "body-parser", "^1.19.0", "dependencies", "npm")

        scan = ScanResult(
            scan_timestamp="2026-11-25T00:00:00Z",
            total_packages_scanned=2,
            total_vulnerabilities=2,
            critical_count=0,
            high_count=2,
            medium_count=0,
            low_count=0,
            packages=[
                PackageScanResult(
                    name="express",
                    version="4.17.1",
                    ecosystem="npm",
                    status="vulnerable",
                    vulnerabilities=[_make_vuln("CVE-2024-29041")],
                ),
                PackageScanResult(
                    name="body-parser",
                    version="1.19.0",
                    ecosystem="npm",
                    status="vulnerable",
                    vulnerabilities=[_make_vuln("CVE-2024-45590")],
                ),
            ],
            vulnerable_packages=["express", "body-parser"],
        )

        async with httpx.AsyncClient() as client:
            plan = await generate_upgrade_plan(client, scan, g, strategy="conservative")
            assert plan.total_steps == 2
            assert plan.total_cves_fixed == 2
            assert plan.unresolvable == []
            assert [s.package for s in plan.steps] == ["body-parser", "express"]
            assert [s.to_version for s in plan.steps] == ["1.20.3", "4.21.1"]
            assert plan.combined_upgrade_command == "npm install body-parser@1.20.3 express@4.21.1"


@pytest.mark.asyncio
async def test_co_solver_resolves_cascading_a_breaks_b_breaks_c():
    with respx.mock() as mock:
        mock.get("https://registry.npmjs.org/pkg-a").mock(
            return_value=httpx.Response(200, json={"versions": {"1.0.0": {}, "2.0.0": {}}})
        )
        mock.get("https://registry.npmjs.org/pkg-a/2.0.0").mock(
            return_value=httpx.Response(200, json={"dependencies": {}})
        )
        mock.get("https://registry.npmjs.org/pkg-b").mock(
            return_value=httpx.Response(200, json={"versions": {"1.0.0": {}, "2.0.0": {}}})
        )
        mock.get("https://registry.npmjs.org/pkg-b/2.0.0").mock(
            return_value=httpx.Response(200, json={"dependencies": {"pkg-a": "^2.0.0", "pkg-c": "^2.0.0"}})
        )
        mock.get("https://registry.npmjs.org/pkg-c").mock(
            return_value=httpx.Response(200, json={"versions": {"1.0.0": {}, "2.0.0": {}}})
        )
        mock.get("https://registry.npmjs.org/pkg-c/2.0.0").mock(
            return_value=httpx.Response(200, json={"dependencies": {}})
        )
        mock.post("https://api.osv.dev/v1/querybatch").mock(
            side_effect=lambda req: httpx.Response(
                200,
                json={
                    "results": [
                        {"vulns": [{"id": "CVE-2024-1111"}]}
                        if (q["package"]["name"] == "pkg-a" and q["version"] == "1.0.0")
                        else {"vulns": []}
                        for q in json.loads(req.content)["queries"]
                    ]
                },
            )
        )

        g = DependencyGraph()
        g.add_node("pkg-a", "1.0.0", "npm")
        g.add_node("pkg-b", "1.0.0", "npm")
        g.add_node("pkg-c", "1.0.0", "npm")
        g.add_edge("pkg-b", "pkg-a", "^1.0.0", "dependencies", "npm")
        g.add_edge("pkg-b", "pkg-c", "^1.0.0", "dependencies", "npm")

        scan = ScanResult(
            scan_timestamp="2026-11-25T00:00:00Z",
            total_packages_scanned=3,
            total_vulnerabilities=1,
            critical_count=1,
            high_count=0,
            medium_count=0,
            low_count=0,
            packages=[
                PackageScanResult(
                    name="pkg-a",
                    version="1.0.0",
                    ecosystem="npm",
                    status="vulnerable",
                    vulnerabilities=[_make_vuln("CVE-2024-1111", severity="CRITICAL")],
                )
            ],
            vulnerable_packages=["pkg-a"],
        )

        async with httpx.AsyncClient() as client:
            plan = await generate_upgrade_plan(client, scan, g, strategy="conservative")
            assert plan.total_steps == 3
            assert plan.unresolvable == []
            step_map = {s.package: s for s in plan.steps}
            assert step_map["pkg-a"].to_version == "2.0.0"
            assert step_map["pkg-b"].to_version == "2.0.0"
            assert step_map["pkg-c"].to_version == "2.0.0"
            # Leaves pkg-a and pkg-c appear BEFORE consumer pkg-b
            orders = [s.package for s in plan.steps]
            assert orders.index("pkg-a") < orders.index("pkg-b")
            assert orders.index("pkg-c") < orders.index("pkg-b")


@pytest.mark.asyncio
async def test_co_solver_rejects_version_pulling_vulnerable_transitive_dep():
    with respx.mock() as mock:
        mock.get("https://registry.npmjs.org/parent").mock(
            return_value=httpx.Response(200, json={"versions": {"1.0.0": {}, "1.1.0": {}, "1.2.0": {}}})
        )
        # 1.1.0 pulls bad-trans@1.0.0 (vulnerable); 1.2.0 drops bad-trans
        mock.get("https://registry.npmjs.org/parent/1.1.0").mock(
            return_value=httpx.Response(200, json={"dependencies": {"bad-trans": "^1.0.0"}})
        )
        mock.get("https://registry.npmjs.org/parent/1.2.0").mock(
            return_value=httpx.Response(200, json={"dependencies": {}})
        )
        mock.get("https://registry.npmjs.org/bad-trans").mock(
            return_value=httpx.Response(200, json={"versions": {"1.0.0": {}}})
        )
        mock.post("https://api.osv.dev/v1/querybatch").mock(
            side_effect=lambda req: httpx.Response(
                200,
                json={
                    "results": [
                        {"vulns": [{"id": "CVE-2024-BAD"}]}
                        if (
                            (q["package"]["name"] == "parent" and q["version"] == "1.0.0")
                            or (q["package"]["name"] == "bad-trans" and q["version"] == "1.0.0")
                        )
                        else {"vulns": []}
                        for q in json.loads(req.content)["queries"]
                    ]
                },
            )
        )

        g = DependencyGraph()
        g.add_node("parent", "1.0.0", "npm")
        scan = ScanResult(
            scan_timestamp="2026-11-25T00:00:00Z",
            total_packages_scanned=1,
            total_vulnerabilities=1,
            critical_count=0,
            high_count=1,
            medium_count=0,
            low_count=0,
            packages=[
                PackageScanResult(
                    name="parent",
                    version="1.0.0",
                    ecosystem="npm",
                    status="vulnerable",
                    vulnerabilities=[_make_vuln("CVE-2024-BAD")],
                )
            ],
            vulnerable_packages=["parent"],
        )

        async with httpx.AsyncClient() as client:
            plan = await generate_upgrade_plan(client, scan, g, strategy="conservative")
            assert plan.total_steps == 1
            assert plan.steps[0].to_version == "1.2.0"


@pytest.mark.asyncio
async def test_co_solver_minimal_strategy_and_unresolvable_alternatives():
    with respx.mock() as mock:
        # 'request' has NO patched version in registry -> unresolvable -> returns curated alternatives
        mock.get("https://registry.npmjs.org/request").mock(
            return_value=httpx.Response(200, json={"versions": {"2.88.2": {}}})
        )
        mock.get("https://registry.npmjs.org/undici").mock(
            return_value=httpx.Response(
                200,
                json={"dist-tags": {"latest": "6.20.0"}, "license": "MIT", "versions": {"6.20.0": {}}},
            )
        )
        mock.get("https://registry.npmjs.org/ky").mock(
            return_value=httpx.Response(
                200,
                json={"dist-tags": {"latest": "1.7.0"}, "license": "MIT", "versions": {"1.7.0": {}}},
            )
        )
        mock.get("https://api.npmjs.org/downloads/point/last-week/undici").mock(
            return_value=httpx.Response(200, json={"downloads": 9000000})
        )
        mock.get("https://api.npmjs.org/downloads/point/last-week/ky").mock(
            return_value=httpx.Response(200, json={"downloads": 1500000})
        )
        mock.post("https://api.osv.dev/v1/querybatch").mock(
            side_effect=lambda req: httpx.Response(
                200,
                json={
                    "results": [
                        {"vulns": [{"id": "CVE-2023-28155"}]} if q["package"]["name"] == "request" else {"vulns": []}
                        for q in json.loads(req.content)["queries"]
                    ]
                },
            )
        )

        g = DependencyGraph()
        g.add_node("request", "2.88.2", "npm")
        g.add_node("low-risk-pkg", "1.0.0", "npm")

        scan = ScanResult(
            scan_timestamp="2026-11-25T00:00:00Z",
            total_packages_scanned=2,
            total_vulnerabilities=2,
            critical_count=0,
            high_count=1,
            medium_count=1,
            low_count=0,
            packages=[
                PackageScanResult(
                    name="request",
                    version="2.88.2",
                    ecosystem="npm",
                    status="vulnerable",
                    vulnerabilities=[_make_vuln("CVE-2023-28155", severity="HIGH")],
                ),
                PackageScanResult(
                    name="low-risk-pkg",
                    version="1.0.0",
                    ecosystem="npm",
                    status="vulnerable",
                    vulnerabilities=[_make_vuln("CVE-2024-MED", severity="MEDIUM")],
                ),
            ],
            vulnerable_packages=["request", "low-risk-pkg"],
        )

        async with httpx.AsyncClient() as client:
            plan = await generate_upgrade_plan(client, scan, g, strategy="minimal")
            assert plan.risk_level == "high"
            assert any("strategy='minimal'" in w for w in plan.warnings)
            assert len(plan.unresolvable) == 1
            assert plan.unresolvable[0].package == "request"
            alt_names = [a.name for a in plan.unresolvable[0].alternatives]
            assert "undici" in alt_names
            assert plan.unresolvable[0].alternatives[0].security_status == "safe"


@pytest.mark.asyncio
async def test_alternatives_and_fix_guidance_verify_compatibility():
    from knowyourdeps.alternatives import get_alternatives
    from knowyourdeps.fix_guidance import generate_fix_guidance
    from knowyourdeps.models import FixGuidanceInput, PackageTarget, SuggestAlternativesInput

    with respx.mock() as mock:
        # 'es-toolkit' is clean and compatible; 'radash' requires typescript@^5.0 (conflicts with installed 4.9.5)
        mock.get("https://registry.npmjs.org/es-toolkit").mock(
            return_value=httpx.Response(
                200,
                json={"dist-tags": {"latest": "1.20.0"}, "license": "MIT", "versions": {"1.20.0": {"dist": {}}}},
            )
        )
        mock.get("https://registry.npmjs.org/radash").mock(
            return_value=httpx.Response(
                200,
                json={
                    "dist-tags": {"latest": "12.0.0"},
                    "license": "MIT",
                    "versions": {"12.0.0": {"dependencies": {"typescript": "^5.0.0"}, "dist": {}}},
                },
            )
        )
        mock.get("https://api.npmjs.org/downloads/point/last-week/es-toolkit").mock(
            return_value=httpx.Response(200, json={"downloads": 500000})
        )
        mock.get("https://api.npmjs.org/downloads/point/last-week/radash").mock(
            return_value=httpx.Response(200, json={"downloads": 900000})
        )
        # Fix guidance targets express -> 4.21.1 requiring body-parser ^1.20.3 against installed 1.19.0
        mock.get("https://registry.npmjs.org/express").mock(
            return_value=httpx.Response(200, json={"versions": {"4.17.1": {}, "4.21.1": {}}})
        )
        mock.get("https://registry.npmjs.org/express/4.21.1").mock(
            return_value=httpx.Response(200, json={"dependencies": {"body-parser": "^1.20.3"}})
        )
        mock.get("https://registry.npmjs.org/body-parser").mock(
            return_value=httpx.Response(200, json={"versions": {"1.19.0": {}, "1.20.3": {}}})
        )
        mock.get("https://registry.npmjs.org/body-parser/1.20.3").mock(
            return_value=httpx.Response(200, json={"dependencies": {}})
        )
        mock.get("https://registry.npmjs.org/body-parser/1.19.0").mock(
            return_value=httpx.Response(200, json={"dependencies": {}})
        )
        mock.get("https://registry.npmjs.org/express/4.17.1").mock(
            return_value=httpx.Response(200, json={"dependencies": {"body-parser": "^1.19.0"}})
        )
        mock.post("https://api.osv.dev/v1/querybatch").mock(
            side_effect=lambda req: httpx.Response(
                200,
                json={
                    "results": [
                        {"vulns": [{"id": "CVE-2024-29041"}]}
                        if (q["package"]["name"] == "express" and q["version"] == "4.17.1")
                        else {"vulns": []}
                        for q in json.loads(req.content)["queries"]
                    ]
                },
            )
        )
        mock.get("https://api.osv.dev/v1/vulns/CVE-2024-29041").mock(
            return_value=httpx.Response(200, json={"id": "CVE-2024-29041", "affected": []})
        )

        async with httpx.AsyncClient() as client:
            alts = await get_alternatives(
                client,
                SuggestAlternativesInput(
                    name="lodash",
                    ecosystem="npm",
                    limit=2,
                    installed_packages=[PackageTarget(name="typescript", version="4.9.5", ecosystem="npm")],
                ),
            )
            # Despite radash having more downloads, compatible es-toolkit ranks first
            assert alts[0].name == "es-toolkit"
            assert alts[0].compatible_with_project is True
            rad = next(a for a in alts if a.name == "radash")
            assert rad.compatible_with_project is False
            assert "typescript ^5.0.0" in (rad.incompatibility_reason or "")

            guidance = await generate_fix_guidance(
                client,
                FixGuidanceInput(
                    package_name="express",
                    current_version="4.17.1",
                    ecosystem="npm",
                    vulnerability_id="CVE-2024-29041",
                    installed_packages=[PackageTarget(name="body-parser", version="1.19.0", ecosystem="npm")],
                ),
            )
            assert guidance.fixed_version == "4.21.1"
            assert guidance.breaking_changes is True
            assert any("body-parser" in n for n in guidance.compatibility_notes)


@pytest.mark.asyncio
async def test_co_solver_pypi_multi_cve_attaches_simulation_and_consumers():
    with respx.mock() as mock:
        mock.get("https://pypi.org/pypi/urllib3/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "releases": {
                        "1.26.4": [{"yanked": False}],
                        "1.26.17": [{"yanked": False}],
                        "1.26.19": [{"yanked": False}],
                    }
                },
            )
        )
        mock.get("https://pypi.org/pypi/urllib3/1.26.19/json").mock(
            return_value=httpx.Response(200, json={"info": {"requires_dist": []}})
        )
        mock.post("https://api.osv.dev/v1/querybatch").mock(
            side_effect=lambda req: httpx.Response(
                200,
                json={
                    "results": [
                        {"vulns": [{"id": "CVE-2023-45803"}, {"id": "CVE-2024-37891"}]}
                        if q["version"] == "1.26.4"
                        else ({"vulns": [{"id": "CVE-2024-37891"}]} if q["version"] == "1.26.17" else {"vulns": []})
                        for q in json.loads(req.content)["queries"]
                    ]
                },
            )
        )

        g = DependencyGraph()
        g.add_node("urllib3", "1.26.4", "pypi")
        g.add_node("requests", "2.31.0", "pypi")
        g.add_edge(ROOT_NODE, "urllib3", "<2.0", "dependencies", "pypi")
        g.add_edge("requests", "urllib3", "<1.27,>=1.21.1", "dependencies", "pypi")

        scan = ScanResult(
            scan_timestamp="2026-11-28T00:00:00Z",
            total_packages_scanned=2,
            total_vulnerabilities=2,
            critical_count=0,
            high_count=1,
            medium_count=1,
            low_count=0,
            packages=[
                PackageScanResult(
                    name="urllib3",
                    version="1.26.4",
                    ecosystem="pypi",
                    status="vulnerable",
                    vulnerabilities=[
                        _make_vuln("CVE-2023-45803", severity="MEDIUM"),
                        _make_vuln("CVE-2024-37891", severity="HIGH"),
                    ],
                )
            ],
            vulnerable_packages=["urllib3"],
        )

        async with httpx.AsyncClient() as client:
            plan = await generate_upgrade_plan(client, scan, g, strategy="conservative")
            assert plan.total_steps == 1
            step = plan.steps[0]
            assert step.package == "urllib3"
            assert step.ecosystem == "pypi"
            assert step.to_version == "1.26.19"
            assert set(step.cves_fixed) == {"CVE-2023-45803", "CVE-2024-37891"}
            assert step.simulation is not None
            assert step.simulation.is_safe is True
            assert any("requests@2.31.0" in c for c in step.consumers_checked)
            assert plan.combined_upgrade_command == "pip install --upgrade urllib3==1.26.19"


@pytest.mark.asyncio
async def test_co_solver_cross_checks_advisory_fixed_version_and_picks_higher_patch():
    """Never pick 1.20.0 when scan advisory GHSA requires >= 1.21.0 even if OSV querybatch missed 1.20.0."""
    with respx.mock() as mock:
        mock.get("https://registry.npmjs.org/axios").mock(
            return_value=httpx.Response(200, json={"versions": {"1.6.0": {}, "1.20.0": {}, "1.21.0": {}}})
        )
        mock.get("https://registry.npmjs.org/axios/1.21.0").mock(
            return_value=httpx.Response(200, json={"dependencies": {}})
        )
        mock.post("https://api.osv.dev/v1/querybatch").mock(
            side_effect=lambda req: httpx.Response(
                200,
                json={
                    "results": [
                        {"vulns": [{"id": "CVE-2024-39338"}]}
                        if q["version"] == "1.6.0"
                        else {"vulns": []}
                        for q in json.loads(req.content)["queries"]
                    ]
                },
            )
        )

        g = DependencyGraph()
        g.add_node("axios", "1.6.0", "npm")
        g.add_edge(ROOT_NODE, "axios", "^1.6.0", "dependencies", "npm")

        scan = ScanResult(
            scan_timestamp="2026-11-29T00:00:00Z",
            total_packages_scanned=1,
            total_vulnerabilities=2,
            critical_count=1,
            high_count=1,
            medium_count=0,
            low_count=0,
            packages=[
                PackageScanResult(
                    name="axios",
                    version="1.6.0",
                    ecosystem="npm",
                    status="vulnerable",
                    vulnerabilities=[
                        VulnerabilityRecord(
                            id="CVE-2024-39338",
                            cve_id="CVE-2024-39338",
                            severity="HIGH",
                            title="SSRF in axios",
                            affected_range="< 1.7.4",
                            fixed_version="1.7.4",
                            affects_installed_version=True,
                        ),
                        VulnerabilityRecord(
                            id="GHSA-r7r7-378m-mqq3",
                            ghsa_id="GHSA-r7r7-378m-mqq3",
                            severity="CRITICAL",
                            title="Header smuggling in axios",
                            affected_range="< 1.21.0",
                            fixed_version="1.21.0",
                            affects_installed_version=True,
                        ),
                    ],
                )
            ],
            vulnerable_packages=["axios"],
        )

        async with httpx.AsyncClient() as client:
            plan = await generate_upgrade_plan(client, scan, g, strategy="conservative")
            assert plan.total_steps == 1
            assert plan.steps[0].to_version == "1.21.0"
            assert plan.steps[0].cves_remaining_count == 0
            assert "GHSA-r7r7-378m-mqq3" in plan.steps[0].cves_fixed


@pytest.mark.asyncio
async def test_co_solver_express_sibling_cascade_and_nested_ms_isolation():
    """Nested debug/node_modules/ms@2.0.0 and sibling serve-static/send edges must not falsely block express."""
    from knowyourdeps.graph import build_dependency_graph

    lock_json = {
        "name": "test-deps",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "test-deps", "version": "1.0.0", "dependencies": {"express": "^4.18.2"}},
            "node_modules/express": {
                "version": "4.18.2",
                "dependencies": {
                    "send": "0.18.0",
                    "serve-static": "1.15.0",
                    "qs": "6.11.0",
                },
            },
            "node_modules/send": {
                "version": "0.18.0",
                "dependencies": {"debug": "2.6.9", "ms": "2.1.3"},
            },
            "node_modules/serve-static": {
                "version": "1.15.0",
                "dependencies": {"send": "0.18.0"},
            },
            "node_modules/qs": {"version": "6.11.0", "dependencies": {}},
            "node_modules/debug": {"version": "2.6.9", "dependencies": {"ms": "2.0.0"}},
            "node_modules/debug/node_modules/ms": {"version": "2.0.0"},
            "node_modules/ms": {"version": "2.1.3"},
        },
    }

    with respx.mock() as mock:
        mock.get("https://registry.npmjs.org/express").mock(
            return_value=httpx.Response(200, json={"versions": {"4.18.2": {}, "4.21.2": {}}})
        )
        mock.get("https://registry.npmjs.org/express/4.21.2").mock(
            return_value=httpx.Response(
                200,
                json={"dependencies": {"send": "0.19.0", "serve-static": "1.16.2", "qs": "6.13.0"}},
            )
        )
        mock.get("https://registry.npmjs.org/send").mock(
            return_value=httpx.Response(200, json={"versions": {"0.18.0": {}, "0.19.0": {}}})
        )
        mock.get("https://registry.npmjs.org/send/0.19.0").mock(
            return_value=httpx.Response(200, json={"dependencies": {"debug": "2.6.9", "ms": "2.1.3"}})
        )
        mock.get("https://registry.npmjs.org/serve-static").mock(
            return_value=httpx.Response(200, json={"versions": {"1.15.0": {}, "1.16.2": {}}})
        )
        mock.get("https://registry.npmjs.org/serve-static/1.16.2").mock(
            return_value=httpx.Response(200, json={"dependencies": {"send": "0.19.0"}})
        )
        mock.get("https://registry.npmjs.org/qs").mock(
            return_value=httpx.Response(200, json={"versions": {"6.11.0": {}, "6.13.0": {}}})
        )
        mock.get("https://registry.npmjs.org/qs/6.13.0").mock(
            return_value=httpx.Response(200, json={"dependencies": {}})
        )
        mock.post("https://api.osv.dev/v1/querybatch").mock(
            side_effect=lambda req: httpx.Response(
                200,
                json={
                    "results": [
                        {"vulns": [{"id": f"CVE-{q['package']['name']}"}]}
                        if (q["package"]["name"], q["version"])
                        in {("express", "4.18.2"), ("send", "0.18.0"), ("serve-static", "1.15.0"), ("qs", "6.11.0")}
                        else {"vulns": []}
                        for q in json.loads(req.content)["queries"]
                    ]
                },
            )
        )

        scan = ScanResult(
            scan_timestamp="2026-11-29T00:00:00Z",
            total_packages_scanned=6,
            total_vulnerabilities=4,
            critical_count=0,
            high_count=4,
            medium_count=0,
            low_count=0,
            packages=[
                PackageScanResult(
                    name="express",
                    version="4.18.2",
                    ecosystem="npm",
                    status="vulnerable",
                    vulnerabilities=[_make_vuln("CVE-express")],
                ),
                PackageScanResult(
                    name="send",
                    version="0.18.0",
                    ecosystem="npm",
                    status="vulnerable",
                    vulnerabilities=[_make_vuln("CVE-send")],
                ),
                PackageScanResult(
                    name="serve-static",
                    version="1.15.0",
                    ecosystem="npm",
                    status="vulnerable",
                    vulnerabilities=[_make_vuln("CVE-serve-static")],
                ),
                PackageScanResult(
                    name="qs",
                    version="6.11.0",
                    ecosystem="npm",
                    status="vulnerable",
                    vulnerabilities=[_make_vuln("CVE-qs")],
                ),
            ],
            vulnerable_packages=["express", "send", "serve-static", "qs"],
        )

        async with httpx.AsyncClient() as client:
            g = await build_dependency_graph(lockfile_content=lock_json, client=client, populate_from_registry=False)
            ms_node = g.get_node("ms", "npm")
            assert ms_node is not None and ms_node.installed_version == "2.1.3"
            plan = await generate_upgrade_plan(client, scan, g, strategy="conservative")
            assert plan.unresolvable == []
            step_map = {s.package: s for s in plan.steps}
            assert step_map["express"].to_version == "4.21.2"
            assert step_map["express"].is_direct is True
            assert step_map["send"].to_version == "0.19.0"
            assert step_map["send"].is_direct is False
            assert step_map["serve-static"].to_version == "1.16.2"
            assert step_map["qs"].to_version == "6.13.0"


@pytest.mark.asyncio
async def test_co_solver_transitive_unresolvable_omits_bogus_alternatives():
    with respx.mock() as mock:
        mock.get("https://registry.npmjs.org/locked-child").mock(
            return_value=httpx.Response(200, json={"versions": {"0.1.0": {}}})
        )
        mock.post("https://api.osv.dev/v1/querybatch").mock(
            return_value=httpx.Response(200, json={"results": [{"vulns": [{"id": "CVE-CHILD"}]}]})
        )
        g = DependencyGraph()
        g.add_node("parent-pkg", "1.0.0", "npm")
        g.add_node("locked-child", "0.1.0", "npm")
        g.add_edge(ROOT_NODE, "parent-pkg", "^1.0.0", "dependencies", "npm")
        g.add_edge("parent-pkg", "locked-child", "0.1.0", "dependencies", "npm")

        scan = ScanResult(
            scan_timestamp="2026-11-29T00:00:00Z",
            total_packages_scanned=2,
            total_vulnerabilities=1,
            critical_count=0,
            high_count=1,
            medium_count=0,
            low_count=0,
            packages=[
                PackageScanResult(
                    name="locked-child",
                    version="0.1.0",
                    ecosystem="npm",
                    status="vulnerable",
                    vulnerabilities=[_make_vuln("CVE-CHILD")],
                )
            ],
            vulnerable_packages=["locked-child"],
        )

        async with httpx.AsyncClient() as client:
            plan = await generate_upgrade_plan(client, scan, g, strategy="conservative")
            assert len(plan.unresolvable) == 1
            unres = plan.unresolvable[0]
            assert unres.is_direct is False
            assert unres.parent_packages == ["parent-pkg"]
            assert unres.alternatives == []
            assert "Cascade failure on" not in unres.blocking_reason_summary
            assert "uninstall" not in unres.suggestion.lower() or "without uninstalling" in unres.suggestion.lower()
