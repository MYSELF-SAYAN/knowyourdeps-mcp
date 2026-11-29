"""Tests for scanner orchestration and deduplication."""

import httpx
import pytest
import respx

from knowyourdeps.models import PackageTarget, ScanInput
from knowyourdeps.scanner import execute_scan


@pytest.mark.asyncio
async def test_execute_scan_with_osv_mock():
    with respx.mock(base_url="https://api.osv.dev/v1") as respx_mock:

        def osv_side_effect(request: httpx.Request):
            import json

            data = json.loads(request.content)
            pkg_name = data.get("package", {}).get("name")
            if pkg_name == "lodash":
                return httpx.Response(
                    200,
                    json={
                        "vulns": [
                            {
                                "id": "GHSA-p6mc-m468-83gw",
                                "aliases": ["CVE-2020-8203"],
                                "summary": "Prototype Pollution in lodash",
                                "details": "High severity prototype pollution",
                                "database_specific": {
                                    "severity": "HIGH",
                                    "cwe_ids": ["CWE-1321"],
                                },
                                "affected": [
                                    {
                                        "ranges": [
                                            {
                                                "type": "ECOSYSTEM",
                                                "events": [
                                                    {"introduced": "0"},
                                                    {"fixed": "4.17.19"},
                                                ],
                                            }
                                        ]
                                    }
                                ],
                            }
                        ]
                    },
                )
            return httpx.Response(200, json={"vulns": []})

        respx_mock.post("/query").mock(side_effect=osv_side_effect)

        async with httpx.AsyncClient() as client:
            scan_input = ScanInput(
                packages=[
                    PackageTarget(name="lodash", version="4.17.15", ecosystem="npm"),
                    PackageTarget(name="safe-pkg", version="1.0.0", ecosystem="npm"),
                ]
            )
            result = await execute_scan(client, scan_input)

            assert result.total_packages_scanned == 2
            assert result.total_vulnerabilities == 1
            assert result.high_count == 1
            assert "lodash" in result.vulnerable_packages
            assert "safe-pkg" in result.clean_packages

            lodash_res = next(p for p in result.packages if p.name == "lodash")
            assert lodash_res.status == "vulnerable"
            assert lodash_res.vulnerabilities[0].cve_id == "CVE-2020-8203"
            assert lodash_res.vulnerabilities[0].severity == "HIGH"


@pytest.mark.asyncio
async def test_pypi_transitive_resolution_uses_pinned_version_and_skips_extras():
    from knowyourdeps.cache import cache
    from knowyourdeps.scanner import resolve_transitive_dependencies

    cache.clear()
    with respx.mock() as mock:
        mock.get("https://pypi.org/pypi/flask/2.2.2/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {
                        "name": "Flask",
                        "version": "2.2.2",
                        "requires_dist": [
                            "Werkzeug>=2.2.2",
                            "asgiref>=3.2; extra == 'async'",
                        ],
                    }
                },
            )
        )

        async with httpx.AsyncClient() as client:
            trans = await resolve_transitive_dependencies(
                client,
                [PackageTarget(name="flask", version="2.2.2", ecosystem="pypi")],
            )
            names = [p.name for p in trans]
            assert "Werkzeug" in names
            assert "asgiref" not in names
            werk = next(p for p in trans if p.name == "Werkzeug")
            assert werk.version == "2.2.2"
            assert werk.ecosystem == "pypi"


@pytest.mark.asyncio
async def test_resolve_transitive_dependencies_recursive_depth_and_real_version():
    """resolve_transitive_dependencies recurses A -> B -> C and picks highest satisfying published version."""
    from knowyourdeps.cache import cache
    from knowyourdeps.scanner import resolve_transitive_dependencies

    cache.clear()
    with respx.mock() as mock:
        mock.get("https://pypi.org/pypi/flask/2.2.2/json").mock(
            return_value=httpx.Response(200, json={"info": {"requires_dist": ["Werkzeug>=2.2.2"]}})
        )
        mock.get("https://pypi.org/pypi/Werkzeug/json").mock(
            return_value=httpx.Response(200, json={"releases": {"2.2.2": [{"yanked": False}], "3.1.3": [{"yanked": False}]}})
        )
        mock.get("https://pypi.org/pypi/Werkzeug/3.1.3/json").mock(
            return_value=httpx.Response(200, json={"info": {"requires_dist": ["MarkupSafe>=2.1.1"]}})
        )
        mock.get("https://pypi.org/pypi/MarkupSafe/json").mock(
            return_value=httpx.Response(200, json={"releases": {"3.0.2": [{"yanked": False}]}})
        )
        mock.get("https://pypi.org/pypi/MarkupSafe/3.0.2/json").mock(
            return_value=httpx.Response(200, json={"info": {"requires_dist": []}})
        )

        async with httpx.AsyncClient() as client:
            trans = await resolve_transitive_dependencies(
                client,
                [PackageTarget(name="flask", version="2.2.2", ecosystem="pypi")],
                max_depth=3,
            )
            by_name = {p.name: p for p in trans}
            assert "Werkzeug" in by_name
            assert by_name["Werkzeug"].version == "3.1.3"
            assert "MarkupSafe" in by_name
            assert by_name["MarkupSafe"].version == "3.0.2"
