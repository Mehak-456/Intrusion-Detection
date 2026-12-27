"""
Tests for Connection-Level FlowAggregator, Self-Traffic Filtering, Queue-Based Sniffer,
and Vectorized Batched Inference.
"""

import pytest
from app.packet_capture.flow_aggregator import FlowAggregator, should_ignore_packet
from app.packet_capture.sniffer import LivePacketSniffer
from app.preprocessing.preprocessor import CONTENT_FEATURES_EXCLUDED, FLOW_OBSERVABLE_FEATURES
from app.ml.pipeline import pipeline
from app.packet_capture.simulator import simulator


def _hdr(ts, src_ip, dst_ip, src_port, dst_port, flags="A", pkt_len=100, protocol="tcp"):
    return {
        "timestamp": ts,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "tcp_flags": flags,
        "pkt_len": pkt_len,
        "wrong_fragment": 0,
        "urgent": 0,
    }


def test_half_finished_handshake_not_emitted():
    """SYN and SYN-ACK alone must NOT emit a flow prediction."""
    agg = FlowAggregator(idle_timeout=15.0, active_timeout=60.0)
    assert agg.process_header(_hdr(1.0, "192.168.1.5", "10.0.0.1", 50000, 80, "S", 60)) is None
    assert agg.process_header(_hdr(1.1, "10.0.0.1", "192.168.1.5", 80, 50000, "SA", 60)) is None
    assert agg.process_header(_hdr(1.2, "192.168.1.5", "10.0.0.1", 50000, 80, "A", 52)) is None
    # One-sided FIN still waits for responder FIN (or timeout)
    assert agg.process_header(_hdr(1.3, "192.168.1.5", "10.0.0.1", 50000, 80, "FA", 52)) is None
    assert len(agg.active_flows) == 1

    # Second FIN completes the connection -> emits once!
    flow = agg.process_header(_hdr(1.4, "10.0.0.1", "192.168.1.5", 80, 50000, "FA", 52))
    assert flow is not None
    assert flow["close_reason"] == "fin_complete"
    assert flow["flag"] == "SF"
    assert flow["src_bytes"] == 164
    assert flow["dst_bytes"] == 112
    assert flow["packet_count"] == 5
    assert len(agg.active_flows) == 0


def test_count_counts_connections_not_packets():
    """50 packets in 1 TCP connection must produce count=1, NOT count=50."""
    agg = FlowAggregator(idle_timeout=15.0, active_timeout=60.0)
    agg.process_header(_hdr(1.0, "192.168.1.10", "10.0.0.2", 51000, 80, "S", 60))
    agg.process_header(_hdr(1.01, "10.0.0.2", "192.168.1.10", 80, 51000, "SA", 60))
    for i in range(46):
        assert agg.process_header(_hdr(1.02 + i * 0.001, "192.168.1.10", "10.0.0.2", 51000, 80, "PA", 200)) is None
    agg.process_header(_hdr(1.5, "192.168.1.10", "10.0.0.2", 51000, 80, "FA", 52))
    flow = agg.process_header(_hdr(1.51, "10.0.0.2", "192.168.1.10", 80, 51000, "FA", 52))
    assert flow is not None
    assert flow["packet_count"] == 50
    assert flow["count"] == 1
    assert flow["srv_count"] == 1

    # No dead unobservable content features emitted
    for excluded in CONTENT_FEATURES_EXCLUDED:
        assert excluded not in flow
    for obs in FLOW_OBSERVABLE_FEATURES:
        assert obs in flow


def test_idle_timeout_emits_half_open_connection():
    """A half-open SYN flood connection is judged once idle_timeout expires."""
    agg = FlowAggregator(idle_timeout=5.0, active_timeout=60.0)
    assert agg.process_header(_hdr(10.0, "172.16.0.5", "10.0.0.9", 40000, 80, "S", 60)) is None
    assert agg.flush_expired(now=12.0) == []
    expired = agg.flush_expired(now=16.0)
    assert len(expired) == 1
    assert expired[0]["close_reason"] == "syn_timeout"
    assert expired[0]["flag"] == "S0"


def test_ignores_app_own_loopback_traffic():
    """Loopback packets touching API/dashboard ports (8000, 5173) must be ignored."""
    agg = FlowAggregator(ignore_ports={8000, 5173})
    assert should_ignore_packet("127.0.0.1", "127.0.0.1", 55000, 8000) is True
    assert should_ignore_packet("127.0.0.1", "127.0.0.1", 5173, 55001) is True
    assert should_ignore_packet("192.168.1.10", "10.0.0.5", 55000, 80) is False

    assert agg.process_header(_hdr(1.0, "127.0.0.1", "127.0.0.1", 55000, 8000, "R", 40)) is None
    assert agg.packets_ignored == 1
    assert agg.packets_seen == 0
    assert agg.flows_completed == 0


def test_sniffer_bpf_filter_excludes_app_ports():
    sniffer = LivePacketSniffer(ignore_ports={8000, 5173})
    bpf = sniffer._build_bpf_filter()
    assert "5173" in bpf and "8000" in bpf and "127.0.0.1" in bpf


def test_predict_batch_matches_single_predictions():
    if not pipeline.load_pipeline():
        pytest.skip("Trained model artifacts not available.")

    flows = [
        simulator.generate_single_packet(p)
        for p in ("normal", "dos", "probe", "r2l", "u2r", "zero_day")
    ]
    batch_res = pipeline.predict_batch(flows)
    assert len(batch_res) == len(flows)
    for raw, b_res in zip(flows, batch_res):
        s_res = pipeline.predict_packet(raw)
        assert b_res["final_classification"] == s_res["final_classification"]
        assert b_res["risk_score"] == s_res["risk_score"]


def test_closed_connection_final_ack_no_ghost():
    """After FIN+FIN or RST, trailing final ACKs/retransmits must NOT spawn ghost connections."""
    agg = FlowAggregator(idle_timeout=15.0, closed_cooldown=5.0)
    # Normal TCP lifecycle ending in FIN+FIN
    agg.process_header(_hdr(1.0, "192.168.1.5", "10.0.0.1", 50000, 443, "S", 66))
    agg.process_header(_hdr(1.01, "10.0.0.1", "192.168.1.5", 443, 50000, "SA", 66))
    agg.process_header(_hdr(1.02, "192.168.1.5", "10.0.0.1", 50000, 443, "FA", 54))
    closed = agg.process_header(_hdr(1.03, "10.0.0.1", "192.168.1.5", 443, 50000, "FA", 54))
    assert closed is not None and closed["close_reason"] == "fin_complete"

    # Final ACK and late duplicate FIN/ACK arrive within cooldown -> MUST be ignored!
    assert agg.process_header(_hdr(1.04, "192.168.1.5", "10.0.0.1", 50000, 443, "A", 54)) is None
    assert agg.process_header(_hdr(1.50, "10.0.0.1", "192.168.1.5", 443, 50000, "FA", 54)) is None
    assert agg.process_header(_hdr(2.00, "192.168.1.5", "10.0.0.1", 50000, 443, "A", 54)) is None
    assert len(agg.active_flows) == 0
    assert agg.ghost_packets_ignored == 3
    assert agg.flush_all(now=3.0) == []

    # A genuine NEW SYN on the same 5-tuple clears cooldown and opens a new connection
    assert agg.process_header(_hdr(3.10, "192.168.1.5", "10.0.0.1", 50000, 443, "S", 66)) is None
    assert len(agg.active_flows) == 1


def test_unanswered_syn_uses_short_timeout():
    """Unanswered SYNs must expire at syn_timeout (3s), not wait idle_timeout (15s)."""
    agg = FlowAggregator(idle_timeout=15.0, syn_timeout=3.0)
    # One unanswered SYN
    assert agg.process_header(_hdr(10.0, "172.16.0.9", "10.0.0.1", 40001, 80, "S", 60)) is None
    # One established flow
    agg.process_header(_hdr(10.0, "192.168.1.5", "10.0.0.1", 40002, 80, "S", 60))
    agg.process_header(_hdr(10.01, "10.0.0.1", "192.168.1.5", 80, 40002, "SA", 60))

    # At t=13.5s (3.5s idle): unanswered SYN MUST expire, established flow MUST stay open!
    expired = agg.flush_expired(now=13.5)
    assert len(expired) == 1
    assert expired[0]["close_reason"] == "syn_timeout"
    assert expired[0]["flag"] == "S0"
    assert len(agg.active_flows) == 1


def test_syn_pileup_alerts_immediately():
    """When >= syn_flood_threshold unanswered SYNs pile up to one host, emit immediate syn_flood_pileup."""
    agg = FlowAggregator(syn_flood_threshold=20, syn_alert_cooldown=10.0)
    emitted = []
    for i in range(25):
        agg.process_header(_hdr(1.0 + i * 0.01, f"172.16.0.{i+1}", "10.0.0.50", 40000 + i, 80, "S", 60))
        emitted.extend(agg.pop_pending_flows())
    assert len(emitted) == 1
    assert emitted[0]["close_reason"] == "syn_flood_pileup"
    assert emitted[0]["flag"] == "S0"
    assert emitted[0]["count"] >= 20


def test_evicted_flows_are_never_dropped():
    """When active_flows is full during a flood, evicted flows MUST be emitted for scoring, not dropped."""
    agg = FlowAggregator(max_active_flows=5, syn_flood_threshold=100)
    for i in range(8):
        agg.process_header(_hdr(1.0 + i * 0.01, f"10.1.0.{i+1}", "10.0.0.2", 50000 + i, 80, "S", 60))
    evicted = agg.pop_pending_flows()
    assert agg.flows_evicted == 3
    assert len(evicted) == 3
    assert all(f["close_reason"] == "evicted" for f in evicted)
    assert len(agg.active_flows) == 5


def test_port_scan_alerts_grouped_into_one(tmp_path):
    """A 200-port scan from one source to one destination must create 1 grouped Alert, not 200."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app.database.models import Base, Alert
    from app.services.alert_engine import process_prediction_and_alert, reset_alert_dedup

    reset_alert_dedup()
    eng = create_engine(f"sqlite:///{tmp_path / 'dedup.db'}")
    Base.metadata.create_all(bind=eng)
    Session = sessionmaker(bind=eng)
    db = Session()
    try:
        for port in range(1, 201):
            raw = {"src_ip": "45.33.32.10", "dst_ip": "10.0.0.1", "src_port": 50000, "dst_port": port,
                   "protocol_type": "tcp", "src_bytes": 0, "dst_bytes": 0, "flag": "REJ"}
            res = {"rf_prediction": "probe", "rf_confidence": 0.92, "autoencoder_mse": 0.15,
                   "is_zero_day": False, "final_classification": "PROBE", "is_threat": True,
                   "risk_score": 55.0 + (port % 5), "severity": "Medium",
                   "recommendation": "Restrict port scanning activity."}
            process_prediction_and_alert(db, raw, res)

        alerts = db.query(Alert).all()
        assert len(alerts) == 1
        assert alerts[0].attack_type == "PROBE"
        assert alerts[0].risk_score == 59.0
        assert "Grouped: 200 events" in alerts[0].recommendation
    finally:
        db.close()
        reset_alert_dedup()


def test_no_live_u2r_override_on_normal_https():
    """Classifier saying normal (77%) with U2R (22%) must stay normal when live overrides are disabled."""
    from app.ml.pipeline import hybrid_decide
    cls, is_threat, _ = hybrid_decide(
        rf_label="normal",
        rf_confidence=0.77,
        ae_is_anomaly=False,
        class_probabilities={"normal": 0.77, "u2r": 0.22, "r2l": 0.01},
        class_thresholds={},
    )
    assert cls == "normal"
    assert is_threat is False


def test_distributed_syn_flood_grouped_by_target(tmp_path):
    """A 300-source distributed SYN/DoS flood targeting one host must produce 1 grouped Alert, not 300."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app.database.models import Base, Alert
    from app.services.alert_engine import process_prediction_and_alert, reset_alert_dedup

    reset_alert_dedup()
    eng = create_engine(f"sqlite:///{tmp_path / 'dos_dedup.db'}")
    Base.metadata.create_all(bind=eng)
    Session = sessionmaker(bind=eng)
    db = Session()
    try:
        for i in range(300):
            raw = {
                "src_ip": f"172.16.{i // 250}.{i % 250 + 1}",
                "dst_ip": "10.0.0.50",
                "src_port": 40000 + i,
                "dst_port": 80,
                "protocol_type": "tcp",
                "src_bytes": 0,
                "dst_bytes": 0,
                "flag": "S0",
            }
            res = {
                "rf_prediction": "dos", "rf_confidence": 0.99, "autoencoder_mse": 0.25,
                "is_zero_day": False, "final_classification": "DOS", "is_threat": True,
                "risk_score": 74.0, "severity": "High",
                "recommendation": "Block source IP address at firewall.",
            }
            process_prediction_and_alert(db, raw, res)

        alerts = db.query(Alert).all()
        assert len(alerts) == 1
        assert alerts[0].attack_type == "DOS"
        assert "300 srcs" in alerts[0].src_ip
        assert "300 events from 300 unique sources" in alerts[0].recommendation
    finally:
        db.close()
        reset_alert_dedup()


def test_live_sniffer_start_returns_false_on_sniff_failure(monkeypatch):
    """If libpcap/Npcap is missing and sniff() raises immediately, start() must return False."""
    import app.packet_capture.sniffer as sniffer_mod

    def _fail_sniff(**kwargs):
        raise OSError("libpcap not found")

    monkeypatch.setattr(sniffer_mod, "HAS_SCAPY", True)
    monkeypatch.setattr(sniffer_mod, "sniff", _fail_sniff)

    sniffer = sniffer_mod.LivePacketSniffer()
    assert sniffer.start(startup_timeout=1.0) is False
    assert sniffer.is_running is False
    assert sniffer.last_error is not None and "libpcap not found" in sniffer.last_error


def test_large_https_download_stays_normal():
    """A legitimate 15 MB HTTPS download through FlowAggregator must classify as normal."""
    if not pipeline.load_pipeline():
        pytest.skip("Trained model artifacts not available.")

    agg = FlowAggregator()
    pkts = [
        _hdr(1.0, "192.168.1.5", "93.184.216.34", 52003, 443, "S", 66),
        _hdr(1.01, "93.184.216.34", "192.168.1.5", 443, 52003, "SA", 66),
        _hdr(1.02, "192.168.1.5", "93.184.216.34", 52003, 443, "PA", 900),
    ]
    for k in range(100):
        pkts.append(_hdr(1.03 + k * 0.08, "93.184.216.34", "192.168.1.5", 443, 52003, "PA", 150_000))
    pkts.append(_hdr(9.05, "192.168.1.5", "93.184.216.34", 52003, 443, "FA", 54))
    pkts.append(_hdr(9.06, "93.184.216.34", "192.168.1.5", 443, 52003, "FA", 54))

    flow = None
    for p in pkts:
        out = agg.process_header(p)
        if out is not None:
            flow = out
    assert flow is not None
    res = pipeline.predict_packet(flow)
    assert res["final_classification"] == "normal", res
    assert res["is_threat"] is False


