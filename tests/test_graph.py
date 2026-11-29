"""Unit tests for DependencyGraph construction, lockfile ingestion, and topological ordering."""

import httpx
import pytest
import respx

from knowyourdeps.cache import cache
from knowyourdeps.graph import (
    ROOT_NODE,
    DependencyGraph,
    build_dependency_graph,
    canonical_pkg_key,
)
from knowyourdeps.models import PackageTarget


@pytest.fixture(autouse=True)
def _clear_cache():
    cache.clear()


def test_graph_nodes_edges_and_pep503_canonicalization():
    g = DependencyGraph()
    g.add_node("Express", "4.17.1", "npm")
    g.add_node("body-parser", "1.19.0", "npm")
    g.add_edge("Express", "body-parser", "^1.19.0", "dependencies", "npm")

    assert len(g.consumers_of("body-parser", "npm")) == 1
    assert g.consumers_of("body-parser", "npm")[0].consumer == "Express"
    assert len(g.dependencies_of("express", "npm")) == 1

    # PEP 503 canonicalization for PyPI
    g.add_node("Requests_OAuthlib", "1.3.1", "pypi")
    assert canonical_pkg_key("requests.oauthlib", "pypi") == "requests-oauthlib"
    assert g.get_node("requests-oauthlib", "pypi") is not None


def test_topological_order_and_cycle_safety():
    g = DependencyGraph()
    g.add_node("express", "4.17.1", "npm")
    g.add_node("body-parser", "1.19.0", "npm")
    g.add_node("raw-body", "2.4.1", "npm")
    g.add_edge("express", "body-parser", "^1.19.0", "dependencies", "npm")
    g.add_edge("body-parser", "raw-body", "~2.4.1", "dependencies", "npm")

    order = g.topological_order()
    assert order.index("raw-body") < order.index("body-parser") < order.index("express")
    assert g.subgraph_affected_by("raw-body", "npm") == {"body-parser", "express"}

    # Cycle safety (A <-> B) must terminate deterministically
    cyclic = DependencyGraph()
    cyclic.add_node("pkg-a", "1.0.0", "npm")
    cyclic.add_node("pkg-b", "1.0.0", "npm")
    cyclic.add_edge("pkg-a", "pkg-b", "^1.0.0", "dependencies", "npm")
    cyclic.add_edge("pkg-b", "pkg-a", "^1.0.0", "dependencies", "npm")
    cyclic_order = cyclic.topological_order()
    assert set(cyclic_order) == {"pkg-a", "pkg-b"}


def test_clone_structural_isolation():
    g = DependencyGraph()
    g.add_node("express", "4.17.1", "npm")
    g.add_node("body-parser", "1.19.0", "npm")
    g.add_edge("express", "body-parser", "^1.19.0", "dependencies", "npm")
    g.add_edge(ROOT_NODE, "express", "^4.17.0", "dependencies", "npm")

    cloned = g.clone()
    cloned.update_node_version("express", "npm", "4.21.1", [("body-parser", "^1.20.3", "dependencies")])

    assert g.get_node("express", "npm").installed_version == "4.17.1"
    assert g.dependencies_of("express", "npm")[0].constraint == "^1.19.0"
    assert cloned.get_node("express", "npm").installed_version == "4.21.1"
    assert cloned.dependencies_of("express", "npm")[0].constraint == "^1.20.3"
    assert len(cloned.root_edges) == 1


@pytest.mark.asyncio
async def test_build_graph_from_package_lock_v3_without_network():
    lock = {
        "name": "my-app",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "my-app", "version": "1.0.0", "dependencies": {"express": "^4.17.0"}},
            "node_modules/express": {
                "version": "4.17.1",
                "dependencies": {"body-parser": "1.19.0"},
            },
            "node_modules/body-parser": {
                "version": "1.19.0",
                "dependencies": {"raw-body": "2.4.1"},
            },
            "node_modules/raw-body": {"version": "2.4.1"},
        },
    }
    graph = await build_dependency_graph(lockfile_content=lock, populate_from_registry=False)
    assert set(graph.nodes.keys()) == {"express", "body-parser", "raw-body"}
    express_cons = graph.consumers_of("express", "npm")
    assert any(e.consumer == ROOT_NODE and e.constraint == "^4.17.0" for e in express_cons)
    bp_cons = graph.consumers_of("body-parser", "npm")
    assert any(e.consumer == "express" and e.constraint == "1.19.0" for e in bp_cons)


@pytest.mark.asyncio
async def test_build_graph_populates_pypi_edges_from_registry():
    with respx.mock() as mock:
        mock.get("https://pypi.org/pypi/requests/2.25.0/json").mock(
            return_value=httpx.Response(
                200,
                json={"info": {"requires_dist": ["urllib3 (<1.27,>=1.21.1)", "PySocks ; extra == 'socks'"]}},
            )
        )
        mock.get("https://pypi.org/pypi/urllib3/1.26.5/json").mock(
            return_value=httpx.Response(200, json={"info": {"requires_dist": []}})
        )
        async with httpx.AsyncClient() as client:
            graph = await build_dependency_graph(
                packages=[
                    PackageTarget(name="requests", version="2.25.0", ecosystem="pypi"),
                    PackageTarget(name="urllib3", version="1.26.5", ecosystem="pypi"),
                ],
                client=client,
                populate_from_registry=True,
            )
            cons = graph.consumers_of("urllib3", "pypi")
            assert len(cons) == 1
            assert cons[0].consumer == "requests"
            assert "<1.27" in cons[0].constraint
            # Inactive extra PySocks was NOT injected as mandatory edge
            assert graph.dependencies_of("requests", "pypi")[0].dependency == "urllib3"


@pytest.mark.asyncio
async def test_populate_graph_recursive_multi_hop_instantiates_unseen_nodes():
    """populate_graph_from_registry(recursive=True) expands A -> B -> C creating unseen transitive DepNodes."""
    with respx.mock() as mock:
        mock.get("https://registry.npmjs.org/pkg-a/1.0.0").mock(
            return_value=httpx.Response(200, json={"dependencies": {"pkg-b": "^2.0.0"}})
        )
        mock.get("https://registry.npmjs.org/pkg-b").mock(
            return_value=httpx.Response(200, json={"versions": {"2.0.0": {}, "2.1.0": {}}})
        )
        mock.get("https://registry.npmjs.org/pkg-b/2.1.0").mock(
            return_value=httpx.Response(200, json={"dependencies": {"pkg-c": "^0.5.0"}})
        )
        mock.get("https://registry.npmjs.org/pkg-c").mock(
            return_value=httpx.Response(200, json={"versions": {"0.5.4": {}}})
        )
        mock.get("https://registry.npmjs.org/pkg-c/0.5.4").mock(
            return_value=httpx.Response(200, json={"dependencies": {}})
        )

        async with httpx.AsyncClient() as client:
            graph = await build_dependency_graph(
                packages=[PackageTarget(name="pkg-a", version="1.0.0", ecosystem="npm")],
                client=client,
                populate_from_registry=True,
                recursive=True,
                max_depth=4,
            )
            assert set(graph.nodes.keys()) == {"pkg-a", "pkg-b", "pkg-c"}
            assert graph.get_node("pkg-b", "npm").installed_version == "2.1.0"
            assert graph.get_node("pkg-c", "npm").installed_version == "0.5.4"
            assert graph.consumers_of("pkg-c", "npm")[0].consumer == "pkg-b"
