"""Integration tests for FastAPI application endpoints and MCP tool registration."""

from fastapi.testclient import TestClient
from mcp.server.mcpserver.exceptions import ToolError

from knowyourdeps.app import app
from knowyourdeps.mcp_server import build_dual_http_app, mcp

client = TestClient(app)


def test_health_endpoint():
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["service"] == "knowyourdeps-mcp"
    assert data["version"] == "1.0.0"


def test_api_parse_requirements():
    content = "flask==3.0.0\nrequests>=2.28.0\n"
    response = client.post("/api/parse/requirements", json={"content": content})
    assert response.status_code == 200
    data = response.json()
    assert data["total_count"] == 2
    assert data["dependencies"][0]["name"] == "flask"
    assert data["dependencies"][0]["pinned_version"] == "3.0.0"


def test_api_parse_package_json():
    content = '{"name": "test-pkg", "dependencies": {"lodash": "4.17.15"}}'
    response = client.post("/api/parse/package-json", json={"content": content})
    assert response.status_code == 200
    data = response.json()
    assert data["total_count"] == 1
    assert data["dependencies"][0]["name"] == "lodash"
    assert data["dependencies"][0]["pinned_version"] == "4.17.15"


def test_api_parse_package_json_accepts_dict():
    payload = {"name": "test-pkg", "dependencies": {"lodash": "4.17.15"}}
    response = client.post("/api/parse/package-json", json={"content": payload})
    assert response.status_code == 200
    data = response.json()
    assert data["total_count"] == 1
    assert data["dependencies"][0]["name"] == "lodash"
    assert data["dependencies"][0]["pinned_version"] == "4.17.15"


def test_api_parse_manifest_auto_detect():
    response = client.post(
        "/api/parse/manifest",
        json={"content": '[project]\nname="app"\ndependencies=["httpx==0.28.1"]'},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["total_count"] == 1
    assert data["dependencies"][0]["name"] == "httpx"
    assert data["dependencies"][0]["pinned_version"] == "0.28.1"


async def test_mcp_server_tools_and_error_surface():
    pkg_payload = {
        "name": "test-app",
        "version": "1.0.0",
        "dependencies": {"lodash": "^4.17.21"},
        "devDependencies": {"typescript": "^5.5.3"},
    }
    res_pkg = await mcp.call_tool("parse_package_json_manifest", {"content": pkg_payload})
    assert not res_pkg.is_error
    assert res_pkg.structured_content["total_count"] == 2

    lock_payload = {
        "name": "test-app",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "test-app", "version": "1.0.0"},
            "node_modules/lodash": {"version": "4.17.21"},
        },
    }
    res_lock = await mcp.call_tool("parse_lock_file", {"content": lock_payload})
    assert not res_lock.is_error
    assert res_lock.structured_content["dependencies"][0]["pinned_version"] == "4.17.21"

    try:
        await mcp.call_tool("parse_requirements_txt", {"file_path": "missing_req.txt"})
        raise AssertionError("Expected ToolError for missing file_path")
    except ToolError as err:
        assert "pass its contents via 'content'" in str(err)


def test_dual_http_app_exposes_mcp_and_sse_routes():
    dual_app = build_dual_http_app()
    paths = {getattr(route, "path", None) for route in dual_app.routes}
    assert "/mcp" in paths
    assert "/sse" in paths
    assert "/messages" in paths or "/messages/" in paths
    assert "/health" in paths


def test_api_alternatives():
    response = client.post("/api/alternatives", json={"name": "lodash", "ecosystem": "npm", "limit": 2})
    assert response.status_code == 200
    data = response.json()
    assert isinstance(data, list)
    assert len(data) >= 1
    assert data[0]["name"] in ["es-toolkit", "radash"]


async def test_mcp_lists_all_18_tools_and_runs_new_remediation_tools():
    tools = await mcp.list_tools()
    names = {t.name for t in tools}
    assert {
        "resolve_safe_upgrade",
        "simulate_upgrade_impact",
        "get_upgrade_plan",
        "generate_suggested_changes_md",
        "analyze_dependency_origins",
        "generate_override_resolutions",
        "generate_vulnerability_mermaid",
        "generate_remediation_mermaid",
        "preview_package_install",
        "generate_full_dependency_mermaid",
    }.issubset(names)
    assert len(names) == 19

    import json

    import httpx
    import respx

    from knowyourdeps.cache import cache

    cache.clear()
    with respx.mock() as mock:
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
        mock.post("https://api.osv.dev/v1/querybatch").mock(
            side_effect=lambda req: httpx.Response(
                200,
                json={
                    "results": [
                        {"vulns": [{"id": "CVE-2024-29041"}]}
                        if (q["package"]["name"] == "express" and q["version"] == "4.17.1")
                        else (
                            {"vulns": [{"id": "CVE-2024-45590"}]}
                            if (q["package"]["name"] == "body-parser" and q["version"] == "1.19.0")
                            else {"vulns": []}
                        )
                        for q in json.loads(req.content)["queries"]
                    ]
                },
            )
        )

        lock_payload = {
            "name": "demo-app",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "demo-app", "version": "1.0.0", "dependencies": {"express": "^4.17.0"}},
                "node_modules/express": {"version": "4.17.1", "dependencies": {"body-parser": "^1.19.0"}},
                "node_modules/body-parser": {"version": "1.19.0"},
            },
        }

        res_resolve = await mcp.call_tool(
            "resolve_safe_upgrade",
            {
                "package_name": "express",
                "current_version": "4.17.1",
                "ecosystem": "npm",
                "lockfile_content": lock_payload,
            },
        )
        assert not res_resolve.is_error
        assert res_resolve.structured_content["best_safe_version"] == "4.21.1"

        res_sim = await mcp.call_tool(
            "simulate_upgrade_impact",
            {
                "package_name": "express",
                "current_version": "4.17.1",
                "target_version": "4.21.1",
                "ecosystem": "npm",
                "lockfile_content": lock_payload,
            },
        )
        assert not res_sim.is_error
        assert res_sim.structured_content["is_safe"] is False
        assert res_sim.structured_content["broken_dependencies"][0]["package"] == "body-parser"

        res_plan = await mcp.call_tool(
            "get_upgrade_plan",
            {
                "scan_result": {
                    "scan_timestamp": "2026-11-25T00:00:00Z",
                    "total_packages_scanned": 2,
                    "total_vulnerabilities": 2,
                    "critical_count": 0,
                    "high_count": 2,
                    "medium_count": 0,
                    "low_count": 0,
                    "packages": [
                        {
                            "name": "express",
                            "version": "4.17.1",
                            "ecosystem": "npm",
                            "status": "vulnerable",
                            "vulnerabilities": [
                                {
                                    "id": "CVE-2024-29041",
                                    "severity": "HIGH",
                                    "title": "XSS",
                                    "affects_installed_version": True,
                                }
                            ],
                        },
                        {
                            "name": "body-parser",
                            "version": "1.19.0",
                            "ecosystem": "npm",
                            "status": "vulnerable",
                            "vulnerabilities": [
                                {
                                    "id": "CVE-2024-45590",
                                    "severity": "HIGH",
                                    "title": "DoS",
                                    "affects_installed_version": True,
                                }
                            ],
                        },
                    ],
                },
                "lockfile_content": lock_payload,
                "strategy": "conservative",
            },
        )
        assert not res_plan.is_error
        assert [s["package"] for s in res_plan.structured_content["steps"]] == ["body-parser", "express"]
        assert [s["to_version"] for s in res_plan.structured_content["steps"]] == ["1.20.3", "4.21.1"]

        cache.clear()
        api_res = client.post(
            "/api/resolve",
            json={
                "package_name": "express",
                "current_version": "4.17.1",
                "ecosystem": "npm",
                "lockfile_content": lock_payload,
            },
        )
        assert api_res.status_code == 200
        assert api_res.json()["best_safe_version"] == "4.21.1"

        api_sim = client.post(
            "/api/simulate",
            json={
                "package_name": "express",
                "current_version": "4.17.1",
                "target_version": "4.21.1",
                "ecosystem": "npm",
                "lockfile_content": lock_payload,
            },
        )
        assert api_sim.status_code == 200
        assert api_sim.json()["is_safe"] is False

        api_plan_md = client.post(
            "/api/report/suggested-changes",
            json={
                "scan_result": {
                    "scan_timestamp": "2026-11-28T00:00:00Z",
                    "total_packages_scanned": 2,
                    "total_vulnerabilities": 2,
                    "critical_count": 0,
                    "high_count": 2,
                    "medium_count": 0,
                    "low_count": 0,
                    "packages": [
                        {
                            "name": "express",
                            "version": "4.17.1",
                            "ecosystem": "npm",
                            "status": "vulnerable",
                            "vulnerabilities": [
                                {
                                    "id": "CVE-2024-29041",
                                    "cve_id": "CVE-2024-29041",
                                    "severity": "HIGH",
                                    "title": "XSS",
                                    "affects_installed_version": True,
                                }
                            ],
                        }
                    ],
                },
                "upgrade_plan": res_plan.structured_content,
                "project_name": "EndpointTest",
            },
        )
        assert api_plan_md.status_code == 200
        assert "npm install body-parser@1.20.3 express@4.21.1" in api_plan_md.json()["content"]
        assert "[`CVE-2024-29041`](https://nvd.nist.gov/vuln/detail/CVE-2024-29041)" in api_plan_md.json()["content"]

        scan_payload = {
            "scan_timestamp": "2026-11-29T00:00:00Z",
            "total_packages_scanned": 2,
            "total_vulnerabilities": 2,
            "critical_count": 0,
            "high_count": 2,
            "medium_count": 0,
            "low_count": 0,
            "packages": [
                {
                    "name": "express",
                    "version": "4.17.1",
                    "ecosystem": "npm",
                    "status": "vulnerable",
                    "vulnerabilities": [
                        {
                            "id": "CVE-2024-29041",
                            "cve_id": "CVE-2024-29041",
                            "severity": "HIGH",
                            "title": "XSS",
                            "fixed_version": "4.21.1",
                            "affects_installed_version": True,
                        }
                    ],
                },
                {
                    "name": "body-parser",
                    "version": "1.19.0",
                    "ecosystem": "npm",
                    "status": "vulnerable",
                    "vulnerabilities": [
                        {
                            "id": "CVE-2024-45590",
                            "cve_id": "CVE-2024-45590",
                            "severity": "HIGH",
                            "title": "DoS",
                            "fixed_version": "1.20.3",
                            "affects_installed_version": True,
                        }
                    ],
                },
            ],
            "vulnerable_packages": ["express", "body-parser"],
        }

        api_origins = client.post(
            "/api/graph/origins",
            json={"scan_result": scan_payload, "lockfile_content": lock_payload},
        )
        assert api_origins.status_code == 200
        orig_map = {o["package"]: o for o in api_origins.json()["origins"]}
        assert orig_map["express"]["is_direct"] is True
        assert orig_map["body-parser"]["is_direct"] is False
        assert "express" in orig_map["body-parser"]["direct_parents"]

        api_overrides = client.post(
            "/api/remediate/overrides",
            json={"scan_result": scan_payload, "dependency_origins": api_origins.json()},
        )
        assert api_overrides.status_code == 200
        assert api_overrides.json()["npm_overrides"]["body-parser"] == ">=1.20.3"

        api_vuln_mmd = client.post(
            "/api/visualize/vulnerabilities",
            json={"scan_result": scan_payload, "dependency_origins": api_origins.json()},
        )
        assert api_vuln_mmd.status_code == 200
        assert "```mermaid" in api_vuln_mmd.json()["mermaid_block"]
        assert "flowchart LR" in api_vuln_mmd.json()["raw_mermaid"]

        api_rem_mmd = client.post(
            "/api/visualize/remediation",
            json={
                "scan_result": scan_payload,
                "upgrade_plan": res_plan.structured_content,
                "dependency_origins": api_origins.json(),
            },
        )
        assert api_rem_mmd.status_code == 200
        assert "```mermaid" in api_rem_mmd.json()["mermaid_block"]
        assert "flowchart TD" in api_rem_mmd.json()["raw_mermaid"]

        # Verify calling the 4 new tools via FastMCP as well
        mcp_orig = await mcp.call_tool(
            "analyze_dependency_origins",
            {"scan_result": scan_payload, "lockfile_content": lock_payload},
        )
        assert not mcp_orig.is_error
        mcp_mmd = await mcp.call_tool(
            "generate_vulnerability_mermaid",
            {"scan_result": scan_payload, "dependency_origins": mcp_orig.structured_content},
        )
        assert not mcp_mmd.is_error
        assert "flowchart LR" in mcp_mmd.structured_content["raw_mermaid"]

        # Test Tool 18: preview_package_install via FastAPI + FastMCP
        api_preview = client.post(
            "/api/preview/install",
            json={
                "package_name": "express",
                "target_version": "4.21.1",
                "ecosystem": "npm",
                "lockfile_content": lock_payload,
            },
        )
        assert api_preview.status_code == 200
        assert api_preview.json()["resolved_version"] == "4.21.1"
        assert api_preview.json()["total_upgraded_packages"] == 1
        assert "```mermaid\nflowchart LR" in api_preview.json()["mermaid_diagram"]["mermaid_block"]

        mcp_preview = await mcp.call_tool(
            "preview_package_install",
            {
                "package_name": "express",
                "target_version": "4.21.1",
                "ecosystem": "npm",
                "lockfile_content": lock_payload,
            },
        )
        assert not mcp_preview.is_error
        assert mcp_preview.structured_content["resolved_version"] == "4.21.1"

        # Test Tool 19: generate_full_dependency_mermaid via FastAPI + FastMCP
        api_full_mmd = client.post(
            "/api/visualize/dependency-graph",
            json={
                "lockfile_content": lock_payload,
                "project_name": "API Graph",
                "direction": "LR",
                "group_by": "ecosystem",
                "output_path": None,
            },
        )
        assert api_full_mmd.status_code == 200
        assert api_full_mmd.json()["diagram_type"] == "full_dependency_graph"
        assert "flowchart LR" in api_full_mmd.json()["raw_mermaid"]
        assert api_full_mmd.json()["mermaid_live_url"].startswith("https://mermaid.live/edit#pako:")

        mcp_full_mmd = await mcp.call_tool(
            "generate_full_dependency_mermaid",
            {
                "lockfile_content": lock_payload,
                "project_name": "MCP Graph",
                "output_path": None,
            },
        )
        assert not mcp_full_mmd.is_error
        assert mcp_full_mmd.structured_content["diagram_type"] == "full_dependency_graph"
        assert mcp_full_mmd.structured_content["direct_nodes_count"] >= 1
