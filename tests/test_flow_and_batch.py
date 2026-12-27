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
    assert expired[0]["close_reason"] == "idle_timeout"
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
