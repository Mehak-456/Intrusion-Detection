"""
API Endpoint Integration Tests using FastAPI TestClient.
"""

import os
from fastapi.testclient import TestClient
from app.main import app
from app.database.connection import init_db

# Ensure tables exist in isolated test DB (configured in conftest.py)
init_db()

client = TestClient(app)


def _get_auth_headers():
    res = client.post(
        "/api/v1/auth/login",
        data={"username": "admin", "password": os.environ["ADMIN_PASSWORD"]},
    )
    assert res.status_code == 200
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def test_root_endpoint():
    response = client.get("/")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "online"


def test_health_endpoint():
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert "cpu_percent" in data
    assert data["database_connected"] is True


def test_capture_status_endpoint():
    response = client.get("/api/v1/capture/status", headers=_get_auth_headers())
    assert response.status_code == 200
    data = response.json()
    assert "mode" in data
    assert "is_active" in data


def test_statistics_endpoint_no_fake_data():
    response = client.get("/api/v1/statistics", headers=_get_auth_headers())
    assert response.status_code == 200
    data = response.json()
    assert "total_packets" in data
    assert "attack_distribution" in data
    # Empty database must NOT return fabricated attack counts
    if data["total_alerts"] == 0:
        assert data["attack_distribution"] == []


def test_cors_headers_production_origin():
    """Verify that requests from the deployed Vercel frontend receive appropriate CORS headers."""
    response = client.options(
        "/api/v1/statistics",
        headers={
            "Origin": "https://intrusion-detection-8afm.vercel.app",
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "Authorization,Content-Type",
        }
    )
    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") == "https://intrusion-detection-8afm.vercel.app"
    assert response.headers.get("access-control-allow-credentials") == "true"


def test_cors_headers_local_origin():
    """Verify that requests from local development frontend receive CORS headers."""
    response = client.options(
        "/api/v1/statistics",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "Authorization,Content-Type",
        }
    )
    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") == "http://localhost:5173"
