"""
Unit Tests for Risk Assessment Engine.
Verifies normal traffic never triggers false Medium/High alerts even on sensitive ports.
"""

from app.services.risk_engine import calculate_risk_score


def test_normal_traffic_risk():
    res = calculate_risk_score(
        classification="normal",
        rf_confidence=0.99,
        ae_mse=0.01,
        ae_threshold=0.05,
        dst_port=0,
        src_bytes=500
    )
    assert res["severity"] == "Low"
    assert res["risk_score"] <= 30.0


def test_normal_traffic_on_sensitive_port_stays_low():
    """High-confidence normal traffic on SSH (22) or DNS (53) must NOT raise false alerts."""
    for port in (22, 23, 53, 80, 443, 3389):
        res = calculate_risk_score(
            classification="normal",
            rf_confidence=0.99,
            ae_mse=0.01,
            ae_threshold=0.05,
            dst_port=port,
            src_bytes=50000
        )
        assert res["severity"] == "Low", f"Port {port} normal traffic got {res}"
        assert res["risk_score"] <= 30.0


def test_dos_attack_risk():
    res = calculate_risk_score(
        classification="dos",
        rf_confidence=0.95,
        ae_mse=0.08,
        ae_threshold=0.05,
        dst_port=80,
        src_bytes=100
    )
    assert res["severity"] in ["Medium", "High"]
    assert res["risk_score"] > 50.0


def test_unusual_traffic_stays_low_no_alert():
    res = calculate_risk_score(
        classification="Unusual Traffic",
        rf_confidence=0.99,
        ae_mse=0.50,
        ae_threshold=0.05,
        dst_port=443,
        src_bytes=500000,
    )
    assert res["severity"] == "Low"
    assert res["risk_score"] < 31.0


def test_zero_day_anomaly_risk():
    res = calculate_risk_score(
        classification="Zero-Day Anomaly",
        rf_confidence=0.40,
        ae_mse=0.25,
        ae_threshold=0.05,
        dst_port=22,
        src_bytes=50000
    )
    assert res["severity"] == "High"
    assert res["risk_score"] >= 70.0
