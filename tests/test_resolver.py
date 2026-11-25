"""Unit tests for find_best_safe_version safe version resolver."""

import json

import httpx
import pytest
import respx

from knowyourdeps.cache import cache
from knowyourdeps.graph import ROOT_NODE, DependencyGraph
from knowyourdeps.resolver import find_best_safe_version


@pytest.fixture(autouse=True)
def _clear_cache():
    cache.clear()


@pytest.mark.asyncio
async def test_resolve_safe_version_npm_respects_root_and_consumer_constraints():
    with respx.mock() as mock:
        mock.get("https://registry.npmjs.org/express").mock(
            return_value=httpx.Response(
                200,
                json={
                    "versions": {
                        "4.17.1": {},
                        "4.18.2": {},
                        "4.19.2": {},
                        "4.20.0": {},
                        "4.21.1": {},
                        "5.0.0-alpha.1": {},
                        "5.0.1": {},
                    }
                },
            )
        )

        def osv_batch(request: httpx.Request):
            body = json.loads(request.content)
            vulns_by_ver = {
                "4.17.1": [{"id": "GHSA-rv95-896h-c2vc"}],
                "4.18.2": [{"id": "GHSA-rv95-896h-c2vc"}],
                "4.19.2": [{"id": "GHSA-qw6h-vgh9-j6wx"}],
            }
            return httpx.Response(
                200,
                json={"results": [{"vulns": vulns_by_ver.get(q["version"], [])} for q in body["queries"]]},
            )

        mock.post("https://api.osv.dev/v1/querybatch").mock(side_effect=osv_batch)

        g = DependencyGraph()
        g.add_node("express", "4.17.1", "npm")
        g.add_edge(ROOT_NODE, "express", "^4.17.0", "dependencies", "npm")

        async with httpx.AsyncClient() as client:
            res_high = await find_best_safe_version(client, "express", "4.17.1", "npm", g, prefer="highest")
            assert res_high.best_safe_version == "4.21.1"
            assert res_high.is_cve_free is True
            assert res_high.satisfies_all_consumers is True
            assert res_high.breaking_changes is False
            assert res_high.upgrade_command == "npm install express@4.21.1"
            assert "5.0.0-alpha.1" not in res_high.all_cve_free_versions

            res_low = await find_best_safe_version(client, "express", "4.17.1", "npm", g, prefer="lowest")
            assert res_low.best_safe_version == "4.20.0"

            res_agg = await find_best_safe_version(
                client, "express", "4.17.1", "npm", g, prefer="highest", respect_root_range=False
            )
            assert res_agg.best_safe_version == "5.0.1"
            assert res_agg.breaking_changes is True


@pytest.mark.asyncio
async def test_resolve_safe_version_reports_consumer_violations_when_blocked():
    with respx.mock() as mock:
        mock.get("https://registry.npmjs.org/pkg-a").mock(
            return_value=httpx.Response(200, json={"versions": {"1.0.0": {}, "1.2.0": {}, "2.0.0": {}}})
        )

        def osv_batch(request: httpx.Request):
            body = json.loads(request.content)
            # Only 2.0.0 is CVE-free
            return httpx.Response(
                200,
                json={
                    "results": [
                        {"vulns": [] if q["version"] == "2.0.0" else [{"id": "CVE-2024-1111"}]} for q in body["queries"]
                    ]
                },
            )

        mock.post("https://api.osv.dev/v1/querybatch").mock(side_effect=osv_batch)

        g = DependencyGraph()
        g.add_node("pkg-a", "1.0.0", "npm")
        g.add_node("pkg-b", "1.0.0", "npm")
        g.add_edge("pkg-b", "pkg-a", "^1.0.0", "dependencies", "npm")

        async with httpx.AsyncClient() as client:
            res = await find_best_safe_version(client, "pkg-a", "1.0.0", "npm", g)
            assert res.best_safe_version is None
            assert res.satisfies_all_consumers is False
            assert res.all_cve_free_versions == ["2.0.0"]
            assert any("pkg-b@1.0.0" in v and "^1.0.0" in v for v in res.constraint_violations)


@pytest.mark.asyncio
async def test_resolve_pypi_filters_yanked_and_falls_back_to_osv_query():
    with respx.mock() as mock:
        mock.get("https://pypi.org/pypi/urllib3/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "releases": {
                        "1.26.5": [{"filename": "urllib3-1.26.5.whl", "yanked": False}],
                        "1.26.18": [{"filename": "urllib3-1.26.18.whl", "yanked": False}],
                        "2.0.7": [{"filename": "urllib3-2.0.7.whl", "yanked": False}],
                        "2.1.0": [{"filename": "urllib3-2.1.0.whl", "yanked": True}],
                    }
                },
            )
        )
        # Simulate querybatch failure so fallback to /query + semver evaluation runs
        mock.post("https://api.osv.dev/v1/querybatch").mock(return_value=httpx.Response(500))
        mock.post("https://api.osv.dev/v1/query").mock(
            return_value=httpx.Response(
                200,
                json={
                    "vulns": [
                        {
                            "id": "GHSA-v845-jxx5-vc9f",
                            "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.26.18"}]}]}],
                        }
                    ]
                },
            )
        )

        g = DependencyGraph()
        g.add_node("urllib3", "1.26.5", "pypi")
        g.add_node("requests", "2.25.0", "pypi")
        g.add_edge("requests", "urllib3", "<1.27,>=1.21.1", "dependencies", "pypi")

        async with httpx.AsyncClient() as client:
            res = await find_best_safe_version(client, "urllib3", "1.26.5", "pypi", g)
            assert res.best_safe_version == "1.26.18"
            assert "2.1.0" not in res.all_cve_free_versions  # yanked excluded
            assert res.upgrade_command == "pip install --upgrade urllib3==1.26.18"


@pytest.mark.asyncio
async def test_resolve_missing_private_package_returns_gracefully():
    with respx.mock() as mock:
        mock.get("https://registry.npmjs.org/@corp/private-lib").mock(return_value=httpx.Response(404))
        mock.get("https://api.deps.dev/v3/systems/NPM/packages/%40corp%2Fprivate-lib").mock(
            return_value=httpx.Response(404)
        )
        async with httpx.AsyncClient() as client:
            res = await find_best_safe_version(client, "@corp/private-lib", "1.0.0", "npm")
            assert res.best_safe_version is None
            assert any("No versions found" in n for n in res.notes)
