"""Integration tests for FastAPI application endpoints."""

from fastapi.testclient import TestClient

from knowyourdeps.app import app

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


def test_api_alternatives():
    response = client.post("/api/alternatives", json={"name": "lodash", "ecosystem": "npm", "limit": 2})
    assert response.status_code == 200
    data = response.json()
    assert isinstance(data, list)
    assert len(data) >= 1
    assert data[0]["name"] in ["es-toolkit", "radash"]
