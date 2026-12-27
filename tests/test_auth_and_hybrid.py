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
    # Default: Normal + AE anomaly -> "Unusual Traffic" (NO alert raised until false alarms drop!)
    assert hybrid_decide("normal", 0.90, True) == ("Unusual Traffic", False, "Unusual Traffic (AE Only)")
    # Opt-in: Normal + AE anomaly with ae_raises_alert=True -> Zero-Day Anomaly
    assert hybrid_decide("normal", 0.90, True, ae_raises_alert=True) == ("Zero-Day Anomaly", True, "Zero-Day Threat")
    # High-confidence attack -> Signature Attack
    assert hybrid_decide("dos", 0.92, False) == ("DOS", True, "Signature Attack (DOS)")
    assert hybrid_decide("probe", 0.65, True) == ("PROBE", True, "Signature Attack (PROBE)")
    # Low-confidence attack + AE anomaly (default vs opt-in)
    assert hybrid_decide("r2l", 0.45, True) == ("Unusual Traffic", False, "Unusual Traffic (AE Only)")
    assert hybrid_decide("r2l", 0.45, True, ae_raises_alert=True) == ("Zero-Day Anomaly", True, "Zero-Day Threat")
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

    # Forward SYN alone (half-finished handshake) must NOT emit a prediction yet
    f1 = extract_features_from_scapy_packet(_FakePkt("192.168.1.10", "10.0.0.5", 50000, 80, "S", 64))
    assert f1 is None

    # Reverse SYN-ACK still open -> returns None
    f2 = extract_features_from_scapy_packet(_FakePkt("10.0.0.5", "192.168.1.10", 80, 50000, "SA", 120))
    assert f2 is None

    # Initiator FIN + Responder FIN closes connection -> emits ONE flow record with exact bytes
    assert extract_features_from_scapy_packet(_FakePkt("192.168.1.10", "10.0.0.5", 50000, 80, "FA", 52)) is None
    completed = extract_features_from_scapy_packet(_FakePkt("10.0.0.5", "192.168.1.10", 80, 50000, "FA", 52))
    assert completed is not None
    assert completed["src_bytes"] == 116
    assert completed["dst_bytes"] == 172
    assert completed["flag"] == "SF"
    assert completed["count"] == 1
    assert completed["dst_host_count"] == 1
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


def test_simulator_r2l_labeled_as_r2l_and_risk_scores_spread():
    """Verify simulated R2L samples classify as R2L and risk scores spread across Low/Medium/High without saturating at 100."""
    if not pipeline.load_pipeline():
        pytest.skip("Trained model artifacts not available.")

    # R2L threat detection check (without aggressive live rare-class override, R2L rows are
    # caught either as R2L directly or as Zero-Day Anomaly by the Autoencoder)
    r2l_caught = 0
    r2l_exact = 0
    r2l_scores = []
    for _ in range(20):
        res = pipeline.predict_packet(simulator.generate_single_packet("r2l"))
        if res["is_threat"]:
            r2l_caught += 1
        if res["final_classification"] == "R2L":
            r2l_exact += 1
        r2l_scores.append(res["risk_score"])
    assert r2l_caught / 20 >= 0.85, f"Expected >=85% simulated R2L caught as threat, got {r2l_caught}/20"
    assert r2l_exact >= 1, f"Expected some simulated R2L labeled R2L directly, got {r2l_exact}/20"

    # Risk spread check: probe < dos < u2r and average attack score < 95 (not saturated at 100)
    probe_scores = [pipeline.predict_packet(simulator.generate_single_packet("probe"))["risk_score"] for _ in range(10)]
    dos_scores = [pipeline.predict_packet(simulator.generate_single_packet("dos"))["risk_score"] for _ in range(10)]
    u2r_scores = [pipeline.predict_packet(simulator.generate_single_packet("u2r"))["risk_score"] for _ in range(10)]
    assert sum(probe_scores) / len(probe_scores) < 70.0  # Medium
    assert 60.0 <= sum(dos_scores) / len(dos_scores) < 90.0
    assert 70.0 <= sum(u2r_scores) / len(u2r_scores) < 96.0
    assert max(probe_scores + dos_scores + r2l_scores + u2r_scores) < 100.0


def test_legacy_default_password_rotates_on_init_db(tmp_path):
    """If an existing admin row still uses 'admin123', _sync_or_warn_account rotates it when env password is set."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app.database.models import Base, User
    from app.database.connection import _sync_or_warn_account
    from app.utils.security import get_password_hash, verify_password

    db_url = f"sqlite:///{tmp_path / 'rotate_test.db'}"
    eng = create_engine(db_url)
    Base.metadata.create_all(bind=eng)
    Session = sessionmaker(bind=eng)
    db = Session()
    try:
        db.add(User(username="admin", hashed_password=get_password_hash("admin123"), role="admin"))
        db.commit()
        _sync_or_warn_account(db, "admin", "admin", "NewStrongPassword!99")
        db.commit()
        updated = db.query(User).filter(User.username == "admin").first()
        assert not verify_password("admin123", updated.hashed_password)
        assert verify_password("NewStrongPassword!99", updated.hashed_password)
    finally:
        db.close()


