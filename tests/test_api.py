"""
API Endpoint Integration Tests using FastAPI TestClient.
"""

import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.database.connection import init_db

# Ensure tables exist
init_db()

client = TestClient(app)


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


def test_capture_status_endpoint():
    response = client.get("/api/v1/capture/status")
    assert response.status_code == 200
    data = response.json()
    assert "mode" in data
    assert "is_active" in data


def test_statistics_endpoint():
    response = client.get("/api/v1/statistics")
    assert response.status_code == 200
    data = response.json()
    assert "total_packets" in data
    assert "attack_distribution" in data
