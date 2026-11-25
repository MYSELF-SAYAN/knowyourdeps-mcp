"""Unit tests for upgrade impact simulation and cascading breakage detection."""

import json

import httpx
import pytest
import respx

from knowyourdeps.cache import cache
from knowyourdeps.graph import DependencyGraph
from knowyourdeps.simulator import simulate_upgrade


@pytest.fixture(autouse=True)
def _clear_cache():
    cache.clear()


@pytest.mark.asyncio
async def test_simulate_upgrade_detects_downstream_breakage_and_new_transitive_cve():
    with respx.mock() as mock:
        mock.get("https://registry.npmjs.org/express/4.21.1").mock(
            return_value=httpx.Response(
                200,
                json={"dependencies": {"body-parser": "^1.20.3", "new-evil-dep": "^1.0.0"}},
            )
        )
        mock.get("https://registry.npmjs.org/body-parser").mock(
            return_value=httpx.Response(200, json={"versions": {"1.19.0": {}, "1.20.3": {}, "2.0.0": {}}})
        )
        mock.get("https://registry.npmjs.org/body-parser/1.20.3").mock(
            return_value=httpx.Response(200, json={"dependencies": {}})
        )
        mock.get("https://registry.npmjs.org/new-evil-dep").mock(
            return_value=httpx.Response(200, json={"versions": {"1.0.0": {}, "1.0.5": {}}})
        )

        def osv_batch(request: httpx.Request):
            body = json.loads(request.content)
            results = []
            for q in body["queries"]:
                name = q["package"]["name"]
                ver = q["version"]
                if name == "express" and ver == "4.17.1":
                    results.append({"vulns": [{"id": "CVE-2024-29041"}]})
                elif name == "new-evil-dep" and ver == "1.0.5":
                    results.append({"vulns": [{"id": "CVE-2024-9999"}]})
                elif name == "body-parser" and ver == "1.19.0":
                    results.append({"vulns": [{"id": "CVE-2024-45590"}]})
                else:
                    results.append({"vulns": []})
            return httpx.Response(200, json={"results": results})

        mock.post("https://api.osv.dev/v1/querybatch").mock(side_effect=osv_batch)

        g = DependencyGraph()
        g.add_node("express", "4.17.1", "npm")
        g.add_node("body-parser", "1.19.0", "npm")
        g.add_edge("express", "body-parser", "^1.19.0", "dependencies", "npm")

        async with httpx.AsyncClient() as client:
            sim = await simulate_upgrade(client, "express", "4.17.1", "4.21.1", "npm", g)
            assert sim.is_safe is False
            assert len(sim.broken_dependencies) == 1
            assert sim.broken_dependencies[0].package == "body-parser"
            assert sim.broken_dependencies[0].constraint == "^1.20.3"
            assert len(sim.new_transitive_deps) == 1
            assert sim.new_transitive_deps[0].name == "new-evil-dep"
            assert sim.new_transitive_deps[0].has_cves is True
            assert "CVE-2024-9999 (new-evil-dep@1.0.5)" in sim.new_cves_introduced
            assert any(step.package == "body-parser" and step.to_version == "1.20.3" for step in sim.cascading_chain)


@pytest.mark.asyncio
async def test_simulate_upgrade_detects_upstream_consumer_cascade_a_to_b_to_c():
    with respx.mock() as mock:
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

        async with httpx.AsyncClient() as client:
            sim = await simulate_upgrade(client, "pkg-a", "1.0.0", "2.0.0", "npm", g)
            assert sim.is_safe is False
            assert len(sim.broken_consumers) == 1
            assert sim.broken_consumers[0].package == "pkg-b"
            chain_pkgs = [(s.package, s.to_version) for s in sim.cascading_chain]
            assert ("pkg-b", "2.0.0") in chain_pkgs
            assert ("pkg-c", "2.0.0") in chain_pkgs


@pytest.mark.asyncio
async def test_simulate_upgrade_clean_patch_returns_is_safe():
    with respx.mock() as mock:
        mock.get("https://registry.npmjs.org/lodash/4.17.21").mock(
            return_value=httpx.Response(200, json={"dependencies": {}})
        )
        mock.post("https://api.osv.dev/v1/querybatch").mock(
            side_effect=lambda req: httpx.Response(
                200,
                json={"results": [{"vulns": []} for _ in json.loads(req.content)["queries"]]},
            )
        )
        g = DependencyGraph()
        g.add_node("lodash", "4.17.15", "npm")

        async with httpx.AsyncClient() as client:
            sim = await simulate_upgrade(client, "lodash", "4.17.15", "4.17.21", "npm", g)
            assert sim.is_safe is True
            assert sim.broken_consumers == []
            assert sim.broken_dependencies == []
            assert sim.new_cves_introduced == []
