"""
Comprehensive Tests for Authentication, Authorization (RBAC), Hybrid Decision Logic,
and Bounded Flow Feature Extraction.
"""

import os
import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.database.connection import init_db
from app.ml.pipeline import hybrid_decide, pipeline
from app.packet_capture.simulator import simulator
from app.packet_capture.feature_extractor import (
    extract_features_from_scapy_packet,
    reset_flow_state,
    FLOW_WINDOW,
    MAX_FLOW_WINDOW,
)

init_db()
client = TestClient(app)


def _login(username: str, password: str) -> str:
    res = client.post(
        "/api/v1/auth/login",
        data={"username": username, "password": password},
    )
    assert res.status_code == 200, res.text
    return res.json()["access_token"]


def test_protected_endpoints_require_login():
    """Verify alerts, capture, logs, packets, predict, and statistics reject unauthenticated calls."""
    assert client.get("/api/v1/alerts").status_code == 401
    assert client.get("/api/v1/alerts/export/csv").status_code == 401
    assert client.get("/api/v1/alerts/export/json").status_code == 401
    assert client.get("/api/v1/packets").status_code == 401
    assert client.get("/api/v1/capture/status").status_code == 401
    assert client.post("/api/v1/capture/start").status_code == 401
    assert client.post("/api/v1/capture/stop").status_code == 401
    assert client.get("/api/v1/logs").status_code == 401
    assert client.post("/api/v1/predict", json={}).status_code == 401
    assert client.get("/api/v1/statistics").status_code == 401
    assert client.get("/api/v1/metrics/models").status_code == 401


def test_register_cannot_pick_admin_role():
    """Self-registration must always assign the least-privilege analyst role even if role='admin' is sent."""
    res = client.post(
        "/api/v1/auth/register",
        json={"username": "new_tester_user", "password": "strongpassword", "role": "admin"},
    )
    assert res.status_code == 201, res.text
    data = res.json()
    assert data["role"] == "analyst"

    # Verify /auth/me agrees
    me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {data['access_token']}"})
    assert me.status_code == 200
    assert me.json()["role"] == "analyst"


def test_invalid_login_rejected():
    res = client.post("/api/v1/auth/login", data={"username": "admin", "password": "wrongpassword"})
    assert res.status_code == 401


def test_rbac_analyst_vs_admin_permissions():
    """Analysts can read alerts/packets/stats, but only admins can access logs, control capture, or delete alerts."""
    analyst_token = _login("analyst", os.environ["ANALYST_PASSWORD"])
    admin_token = _login("admin", os.environ["ADMIN_PASSWORD"])
    analyst_headers = {"Authorization": f"Bearer {analyst_token}"}
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    # Analyst allowed read endpoints
    assert client.get("/api/v1/alerts", headers=analyst_headers).status_code == 200
    assert client.get("/api/v1/packets", headers=analyst_headers).status_code == 200
    assert client.get("/api/v1/capture/status", headers=analyst_headers).status_code == 200
    assert client.get("/api/v1/statistics", headers=analyst_headers).status_code == 200

    # Analyst forbidden on admin-only endpoints
    assert client.get("/api/v1/logs", headers=analyst_headers).status_code == 403
    assert client.post("/api/v1/capture/start?mode=simulation", headers=analyst_headers).status_code == 403
    assert client.post("/api/v1/capture/stop", headers=analyst_headers).status_code == 403
    assert client.delete("/api/v1/alerts/99999", headers=analyst_headers).status_code == 403

    # Admin allowed on admin-only endpoints
    assert client.get("/api/v1/logs", headers=admin_headers).status_code == 200
    assert client.post("/api/v1/capture/stop", headers=admin_headers).status_code == 200
    # Delete non-existent alert returns 404 (not 403) confirming permission check passed
    assert client.delete("/api/v1/alerts/99999", headers=admin_headers).status_code == 404


def test_hybrid_decision_all_branches():
    """Verify every branch of the hybrid classifier + autoencoder decision function."""
    # Normal + not anomaly -> Normal
    assert hybrid_decide("normal", 0.98, False) == ("normal", False, "Normal Traffic")
    # Normal + anomaly -> Zero-Day Anomaly
    assert hybrid_decide("normal", 0.90, True) == ("Zero-Day Anomaly", True, "Zero-Day Threat")
    # High-confidence attack -> Signature Attack
    assert hybrid_decide("dos", 0.92, False) == ("DOS", True, "Signature Attack (DOS)")
    assert hybrid_decide("probe", 0.65, True) == ("PROBE", True, "Signature Attack (PROBE)")
    # Low-confidence attack + anomaly -> Zero-Day Anomaly
    assert hybrid_decide("r2l", 0.45, True) == ("Zero-Day Anomaly", True, "Zero-Day Threat")
    # Low-confidence attack + no anomaly -> Low Confidence Attack
    assert hybrid_decide("u2r", 0.45, False) == ("U2R", True, "Low Confidence Attack (U2R)")


def test_feature_extractor_bidirectional_flow_and_bounded_window():
    """Ensure live feature extractor aggregates real bidirectional bytes without randomness and bounds memory."""
    reset_flow_state()

    class _FakeIP:
        def __init__(self, src, dst):
            self.src = src
            self.dst = dst
            self.frag = 0

    class _FakeTCP:
        def __init__(self, sport, dport, flags):
            self.sport = sport
            self.dport = dport
            self.flags = flags
            self.urgptr = 0

    class _FakePkt:
        def __init__(self, src, dst, sport, dport, flags, size):
            self._ip = _FakeIP(src, dst)
            self._tcp = _FakeTCP(sport, dport, flags)
            self._size = size

        def haslayer(self, name):
            return name in ("IP", "TCP")

        def __getitem__(self, name):
            return self._ip if name == "IP" else self._tcp

        def __len__(self):
            return self._size

    # Forward packet (initiator -> responder): dst_bytes MUST be 0 (not random!)
    f1 = extract_features_from_scapy_packet(_FakePkt("192.168.1.10", "10.0.0.5", 50000, 80, "S", 64))
    assert f1["src_bytes"] == 64
    assert f1["dst_bytes"] == 0
    assert f1["flag"] == "S0"

    # Reverse packet (responder -> initiator): updates dst_bytes deterministically
    f2 = extract_features_from_scapy_packet(_FakePkt("10.0.0.5", "192.168.1.10", 80, 50000, "SA", 120))
    assert f2["src_bytes"] == 64
    assert f2["dst_bytes"] == 120
    assert f2["flag"] == "SF"
    assert f2["dst_host_count"] >= 1
    assert FLOW_WINDOW.maxlen == MAX_FLOW_WINDOW


def test_cors_rejects_untrusted_vercel_origin():
    """Verify arbitrary *.vercel.app origins are NOT trusted (no wildcard allow_origin_regex)."""
    response = client.options(
        "/api/v1/statistics",
        headers={
            "Origin": "https://untrusted-random-site.vercel.app",
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "Authorization,Content-Type",
        },
    )
    assert response.headers.get("access-control-allow-origin") != "https://untrusted-random-site.vercel.app"
    assert response.headers.get("access-control-allow-origin") is None


def test_simulated_normal_traffic_stays_mostly_normal():
    """At least 90% of simulated normal samples must classify as 'normal' through the real hybrid pipeline."""
    if not pipeline.load_pipeline():
        pytest.skip("Trained model artifacts not available.")

    total = 40
    normal_count = 0
    for _ in range(total):
        pkt = simulator.generate_single_packet("normal")
        res = pipeline.predict_packet(pkt)
        if res["final_classification"].lower() == "normal" and not res["is_threat"]:
            normal_count += 1

    assert normal_count / total >= 0.90, (
        f"Too many false alarms on simulated normal traffic: {normal_count}/{total} stayed normal"
    )

