"""Unit and integration tests for recursive pre-install dry-run prediction (`preview_package_install`)."""

import json

import httpx
import pytest
import respx

from knowyourdeps.cache import cache
from knowyourdeps.constraints import build_marker_environment, parse_pep508_dependency
from knowyourdeps.install_preview import preview_package_install
from knowyourdeps.models import PreviewInstallInput


@pytest.fixture(autouse=True)
def _clear_cache():
    cache.clear()


def test_pep508_environment_markers_filter_platform_and_python_version():
    linux_env = build_marker_environment(python_version="3.12", sys_platform="linux")
    win_env = build_marker_environment(python_version="3.10", sys_platform="win32")

    assert parse_pep508_dependency("pywin32>=306; sys_platform == 'win32'", marker_env=linux_env) is None
    assert parse_pep508_dependency("pywin32>=306; sys_platform == 'win32'", marker_env=win_env) == (
        "pywin32",
        ">=306",
        False,
    )
    assert parse_pep508_dependency("tomli>=2.0; python_version < '3.11'", marker_env=linux_env) is None
    assert parse_pep508_dependency("tomli>=2.0; python_version < '3.11'", marker_env=win_env) == (
        "tomli",
        ">=2.0",
        False,
    )


@pytest.mark.asyncio
async def test_preview_npm_recursive_tree_reused_nested_duplicate_and_deep_cve():
    """Simulates installing pkg-a@2.0.0 -> pkg-b@1.2.0 -> pkg-c@3.0.0 -> pkg-d@1.0.0 (with CVE)
    alongside an existing package-lock.json where:
      - pkg-b reuses existing 1.2.0
      - pkg-n conflicts on major (^2.0.0 vs express requiring ^1.0.0) -> npm nested duplicate
    """
    lock_json = {
        "name": "my-app",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "my-app", "version": "1.0.0", "dependencies": {"express": "^4.18.2"}},
            "node_modules/express": {
                "version": "4.18.2",
                "dependencies": {"pkg-b": "^1.0.0", "pkg-n": "^1.0.0"},
            },
            "node_modules/pkg-b": {"version": "1.2.0", "dependencies": {}},
            "node_modules/pkg-n": {"version": "1.4.0", "dependencies": {}},
        },
    }

    with respx.mock() as mock:
        mock.get("https://registry.npmjs.org/pkg-a").mock(
            return_value=httpx.Response(
                200,
                json={
                    "dist-tags": {"latest": "2.0.0"},
                    "versions": {
                        "2.0.0": {
                            "dependencies": {"pkg-b": "^1.0.0", "pkg-c": "^3.0.0", "pkg-n": "^2.0.0"},
                            "peerDependencies": {"opt-peer": ">=1.0.0"},
                            "peerDependenciesMeta": {"opt-peer": {"optional": True}},
                        }
                    },
                },
            )
        )
        mock.get("https://registry.npmjs.org/pkg-c").mock(
            return_value=httpx.Response(
                200,
                json={"versions": {"3.0.0": {"dependencies": {"pkg-d": "^1.0.0"}}}},
            )
        )
        mock.get("https://registry.npmjs.org/pkg-d").mock(
            return_value=httpx.Response(
                200,
                json={
                    "versions": {
                        "1.0.0": {"dependencies": {}},
                        "1.1.0": {"dependencies": {"pkg-e": "^0.2.0"}},
                    }
                },
            )
        )
        mock.get("https://registry.npmjs.org/pkg-e").mock(
            return_value=httpx.Response(
                200,
                json={"versions": {"0.2.1": {"dependencies": {}}}},
            )
        )
        mock.get("https://registry.npmjs.org/pkg-n").mock(
            return_value=httpx.Response(
                200,
                json={"versions": {"1.4.0": {"dependencies": {}}, "2.1.0": {"dependencies": {}}}},
            )
        )
        mock.post("https://api.osv.dev/v1/querybatch").mock(
            side_effect=lambda req: httpx.Response(
                200,
                json={
                    "results": [
                        {"vulns": [{"id": "CVE-DEEP-9999"}]}
                        if (q["package"]["name"] == "pkg-d" and q["version"] == "1.1.0")
                        else {"vulns": []}
                        for q in json.loads(req.content)["queries"]
                    ]
                },
            )
        )

        async with httpx.AsyncClient() as client:
            res = await preview_package_install(
                client,
                PreviewInstallInput(
                    package_name="pkg-a",
                    target_version="2.0.0",
                    ecosystem="npm",
                    lockfile_content=lock_json,
                    max_depth=5,
                ),
            )

        assert res.resolved_version == "2.0.0"
        assert res.max_depth_reached == 3
        assert res.install_verdict == "RISKY_CVES_DETECTED"
        assert res.total_predicted_cves == 1
        assert res.total_reused_packages == 1  # pkg-b reused at 1.2.0
        assert res.total_nested_duplicates == 1  # pkg-n@2.1.0 nested duplicate
        assert res.total_new_packages == 3  # pkg-c@3.0.0 + pkg-d@1.1.0 + pkg-e@0.2.1

        by_name = {n.name: n for n in res.predicted_dependencies}
        assert by_name["pkg-b"].placement == "reused_existing"
        assert by_name["pkg-b"].resolved_version == "1.2.0"
        assert by_name["pkg-c"].placement == "new_hoisted"
        assert by_name["pkg-d"].resolved_version == "1.1.0"
        assert by_name["pkg-d"].cve_ids == ["CVE-DEEP-9999"]
        assert by_name["pkg-e"].depth == 3
        assert by_name["pkg-n"].placement == "nested_duplicate"
        assert any("pkg-a@2.0.0 -> pkg-c@3.0.0 -> pkg-d@1.1.0 -> pkg-e@0.2.1" in c for c in res.dependency_chains)
        assert any("optional peerDependency" in s for s in res.skipped_by_markers_or_optional)
        assert res.mermaid_diagram is not None
        assert "```mermaid\nflowchart LR" in res.mermaid_diagram.mermaid_block


@pytest.mark.asyncio
async def test_preview_npm_peer_dependency_conflict_blocks_install():
    """Required peerDependency mismatch with installed workspace package produces blocking ERESOLVE conflict."""
    lock_json = {
        "name": "web-app",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "web-app", "version": "1.0.0", "dependencies": {"react": "17.0.2"}},
            "node_modules/react": {"version": "17.0.2", "dependencies": {}},
        },
    }

    with respx.mock() as mock:
        mock.get("https://registry.npmjs.org/new-ui-kit").mock(
            return_value=httpx.Response(
                200,
                json={"versions": {"3.0.0": {"peerDependencies": {"react": "^18.0.0"}}}},
            )
        )
        mock.get("https://registry.npmjs.org/react").mock(
            return_value=httpx.Response(200, json={"versions": {"17.0.2": {}, "18.3.1": {}}})
        )
        mock.post("https://api.osv.dev/v1/querybatch").mock(
            return_value=httpx.Response(200, json={"results": [{"vulns": []}]})
        )

        async with httpx.AsyncClient() as client:
            res = await preview_package_install(
                client,
                PreviewInstallInput(
                    package_name="new-ui-kit",
                    target_version="3.0.0",
                    ecosystem="npm",
                    lockfile_content=lock_json,
                ),
            )

        assert res.install_verdict == "CONFLICT_BLOCKED"
        assert any(c.conflict_type == "peer_dependency_mismatch" and c.blocking for c in res.conflicts)


@pytest.mark.asyncio
async def test_preview_pypi_flat_conflict_and_marker_filtering():
    """PyPI single-environment SAT-style conflict flags blocking resolution failure + honors platform/python markers."""
    requirements = "legacy-sdk==1.0.0\nurllib3==1.26.19\n"

    with respx.mock() as mock:
        mock.get("https://pypi.org/pypi/legacy-sdk/1.0.0/json").mock(
            return_value=httpx.Response(200, json={"info": {"requires_dist": ["urllib3<2.0,>=1.21.1"]}})
        )
        mock.get("https://pypi.org/pypi/urllib3/1.26.19/json").mock(
            return_value=httpx.Response(200, json={"info": {"requires_dist": []}})
        )
        mock.get("https://pypi.org/pypi/modern-client/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "releases": {
                        "2.0.0": [{"yanked": False}],
                    },
                    "info": {"requires_python": ">=3.10"},
                },
            )
        )
        mock.get("https://pypi.org/pypi/modern-client/2.0.0/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {
                        "requires_python": ">=3.10",
                        "requires_dist": [
                            "httpx>=0.27.0",
                            "pywin32>=306; sys_platform == 'win32'",
                        ],
                    }
                },
            )
        )
        mock.get("https://pypi.org/pypi/httpx/json").mock(
            return_value=httpx.Response(
                200,
                json={"releases": {"0.27.2": [{"yanked": False}]}},
            )
        )
        mock.get("https://pypi.org/pypi/httpx/0.27.2/json").mock(
            return_value=httpx.Response(
                200,
                json={"info": {"requires_dist": ["urllib3>=2.2.0"]}},
            )
        )
        mock.get("https://pypi.org/pypi/urllib3/json").mock(
            return_value=httpx.Response(
                200,
                json={"releases": {"1.26.19": [{"yanked": False}], "2.2.3": [{"yanked": False}]}},
            )
        )
        mock.get("https://pypi.org/pypi/urllib3/2.2.3/json").mock(
            return_value=httpx.Response(200, json={"info": {"requires_dist": []}})
        )
        mock.post("https://api.osv.dev/v1/querybatch").mock(
            side_effect=lambda req: httpx.Response(
                200,
                json={"results": [{"vulns": []} for _ in json.loads(req.content)["queries"]]},
            )
        )

        async with httpx.AsyncClient() as client:
            res = await preview_package_install(
                client,
                PreviewInstallInput(
                    package_name="modern-client",
                    target_version=">=2.0.0",
                    ecosystem="pypi",
                    manifest_content=requirements,
                    python_version="3.12",
                    platform="linux",
                    max_depth=4,
                ),
            )

        assert res.install_verdict == "CONFLICT_BLOCKED"
        assert any(c.package == "urllib3" and c.conflict_type == "pypi_resolution_conflict" and c.blocking for c in res.conflicts)
        assert any("pywin32" in s for s in res.skipped_by_markers_or_optional)
        by_name = {n.name: n for n in res.predicted_dependencies}
        assert by_name["httpx"].resolved_version == "0.27.2"
        assert by_name["urllib3"].placement == "resolution_conflict"
