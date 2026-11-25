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
