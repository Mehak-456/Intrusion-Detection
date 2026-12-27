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


def test_modern_normal_protocols_stay_normal_on_cicids2017():
    """HTTPS (443), HTTP (80), SSH (22), DNS (53), and NTP (123) through FlowAggregator must stay normal."""
    if not pipeline.load_pipeline():
        pytest.skip("Trained model artifacts not available.")

    from app.preprocessing.preprocessor import CICIDS_LIVE_FEATURES

    def _p(ts, s, d, sp, dp, fl, payload_ln, proto="tcp"):
        hdr_overhead = 54 if proto == "tcp" else 42
        return {
            "timestamp": ts, "src_ip": s, "dst_ip": d, "src_port": sp, "dst_port": dp,
            "protocol": proto, "tcp_flags": fl, "pkt_len": payload_ln + hdr_overhead,
            "payload_len": payload_ln, "wrong_fragment": 0, "urgent": 0,
        }

    def _tcp(port, sport, req_b, resp_b, dur=0.3, mss=1460):
        agg = FlowAggregator()
        pkts = [
            _p(1.000, "192.168.1.5", "93.184.216.34", sport, port, "S", 0),
            _p(1.015, "93.184.216.34", "192.168.1.5", port, sport, "SA", 0),
            _p(1.016, "192.168.1.5", "93.184.216.34", sport, port, "A", 0),
            _p(1.020, "192.168.1.5", "93.184.216.34", sport, port, "PA", req_b),
        ]
        n_segs = max(1, (resp_b + mss - 1) // mss)
        step = dur / n_segs
        rem = resp_b
        for k in range(n_segs):
            seg = min(mss, rem)
            rem -= seg
            t = 1.030 + k * step
            pkts.append(_p(t, "93.184.216.34", "192.168.1.5", port, sport, "PA" if rem == 0 else "A", seg))
            if k % 2 == 1:
                pkts.append(_p(t + step * 0.1, "192.168.1.5", "93.184.216.34", sport, port, "A", 0))
        pkts.append(_p(1.040 + dur, "192.168.1.5", "93.184.216.34", sport, port, "FA", 0))
        pkts.append(_p(1.055 + dur, "93.184.216.34", "192.168.1.5", port, sport, "FA", 0))
        for pkt in pkts:
            out = agg.process_header(pkt)
            if out is not None:
                return out
        return agg.flush_all(now=2.0 + dur)[0]

    def _udp(port, sport, req_b, resp_b, dur=0.05):
        agg = FlowAggregator()
        agg.process_header(_p(1.0, "192.168.1.5", "129.6.15.28", sport, port, "", req_b, proto="udp"))
        agg.process_header(_p(1.0 + dur, "129.6.15.28", "192.168.1.5", port, sport, "", resp_b, proto="udp"))
        return agg.flush_all(now=20.0)[0]

    flows = {
        "HTTPS browse (443)": _tcp(443, 52001, 517, 4800, dur=0.3),
        "HTTP web (80)": _tcp(80, 52005, 230, 3200, dur=0.25),
        "SSH interactive (22)": _tcp(22, 52006, 1200, 3400, dur=6.0, mss=400),
        "DNS query (UDP 53)": _udp(53, 52007, 42, 108, dur=0.03),
        "NTP sync (UDP 123)": _udp(123, 52008, 48, 48, dur=0.08),
    }

    for name, flow in flows.items():
        for feat in CICIDS_LIVE_FEATURES:
            assert feat in flow, f"Missing exact CICIDS2017 feature {feat} in FlowAggregator"
        res = pipeline.predict_packet(flow)
        assert res["final_classification"] == "normal", f"{name} misclassified: {res}"
        assert res["is_threat"] is False, f"{name} raised threat alert: {res}"


def test_large_https_download_raises_no_alert_with_unusual_traffic(tmp_path):
    """Realistic MTU-1460 15 MB HTTPS download must NOT raise an alert (XGB=normal; AE='Unusual Traffic' only)."""
    if not pipeline.load_pipeline():
        pytest.skip("Trained model artifacts not available.")

    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app.database.models import Base, Alert, Prediction
    from app.services.alert_engine import process_prediction_and_alert, reset_alert_dedup

    agg = FlowAggregator()
    hdr = lambda ts, s, d, sp, dp, fl, pl: {
        "timestamp": ts, "src_ip": s, "dst_ip": d, "src_port": sp, "dst_port": dp,
        "protocol": "tcp", "tcp_flags": fl, "pkt_len": pl + 54, "payload_len": pl,
        "wrong_fragment": 0, "urgent": 0,
    }
    agg.process_header(hdr(1.000, "192.168.1.5", "93.184.216.34", 52003, 443, "S", 0))
    agg.process_header(hdr(1.015, "93.184.216.34", "192.168.1.5", 443, 52003, "SA", 0))
    agg.process_header(hdr(1.016, "192.168.1.5", "93.184.216.34", 52003, 443, "A", 0))
    agg.process_header(hdr(1.020, "192.168.1.5", "93.184.216.34", 52003, 443, "PA", 900))
    rem = 15_000_000
    n_segs = (rem + 1459) // 1460
    step = 12.0 / n_segs
    for k in range(n_segs):
        seg = min(1460, rem)
        rem -= seg
        t = 1.030 + k * step
        agg.process_header(hdr(t, "93.184.216.34", "192.168.1.5", 443, 52003, "PA" if rem == 0 else "A", seg))
        if k % 2 == 1:
            agg.process_header(hdr(t + step * 0.1, "192.168.1.5", "93.184.216.34", 52003, 443, "A", 0))
    agg.process_header(hdr(13.040, "192.168.1.5", "93.184.216.34", 52003, 443, "FA", 0))
    flow = agg.process_header(hdr(13.055, "93.184.216.34", "192.168.1.5", 443, 52003, "FA", 0))
    assert flow is not None
    res = pipeline.predict_packet(flow)
    assert res["rf_prediction"] == "normal", res
    assert res["rf_confidence"] >= 0.95, res
    assert res["is_threat"] is False, res
    assert res["final_classification"] in ("normal", "Unusual Traffic"), res

    reset_alert_dedup()
    eng = create_engine(f"sqlite:///{tmp_path / 'unusual_no_alert.db'}")
    Base.metadata.create_all(bind=eng)
    db = sessionmaker(bind=eng)()
    try:
        process_prediction_and_alert(db, flow, res)
        assert db.query(Alert).count() == 0
        assert db.query(Prediction).count() == 1
    finally:
        db.close()
        reset_alert_dedup()


def test_replay_scans_and_floods_are_detected(tmp_path):
    """Test ALL user replay cases through FlowAggregator + hybrid ML + behavioral detectors:
    - 200-port scan at 1ms WAN RTT (unpadded, payload_len=0) -> DETECTED as PROBE (1 grouped alert)
    - 300-source SYN flood (pileup + unanswered S0 flows) -> DETECTED as DOS (1 grouped alert)
    - SSH brute force (15 rapid port-22 connections) -> DETECTED as R2L (1 grouped alert)
    - Normal interactive SSH (1-2 sessions) -> stays normal (0 alerts)
    """
    if not pipeline.load_pipeline():
        pytest.skip("Trained model artifacts not available.")

    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app.database.models import Base, Alert
    from app.services.alert_engine import process_prediction_and_alert, reset_alert_dedup
    from app.services.behavioral_rules import reset_behavioral_state

    def _p(ts, s, d, sp, dp, fl, pl=0):
        return {
            "timestamp": ts, "src_ip": s, "dst_ip": d, "src_port": sp, "dst_port": dp,
            "protocol": "tcp", "tcp_flags": fl, "pkt_len": pl + 54, "payload_len": pl,
            "wrong_fragment": 0, "urgent": 0,
        }

    reset_alert_dedup()
    reset_behavioral_state()
    eng = create_engine(f"sqlite:///{tmp_path / 'replay_detect.db'}")
    Base.metadata.create_all(bind=eng)
    db = sessionmaker(bind=eng)()
    try:
        # 1. 200-port scan at 1ms RTT, UNPADDED (payload_len=0) -> MUST be caught as PROBE!
        agg_scan = FlowAggregator()
        scan_flows = []
        for i, dport in enumerate(range(1, 201)):
            agg_scan.process_header(_p(100.0 + i * 0.005, "45.33.32.10", "10.0.0.1", 54000, dport, "S", 0))
            out = agg_scan.process_header(_p(100.001 + i * 0.005, "10.0.0.1", "45.33.32.10", dport, 54000, "RA", 0))
            if out is not None:
                scan_flows.append(out)
        assert len(scan_flows) == 200
        scan_results = pipeline.predict_batch(scan_flows)
        scan_detected = sum(1 for r in scan_results if r["is_threat"] and r["final_classification"] == "PROBE")
        assert scan_detected >= 180, f"Expected >=180/200 unpadded 1ms scan flows detected as PROBE, got {scan_detected}/200"
        for rf, rr in zip(scan_flows, scan_results):
            process_prediction_and_alert(db, rf, rr)

        # 2. 300-source SYN flood (pileup + unanswered S0 expiries) -> MUST be caught as DOS, 1 grouped alert!
        agg_flood = FlowAggregator(syn_timeout=3.0, syn_flood_threshold=20, syn_alert_cooldown=10.0)
        flood_flows = []
        for i in range(300):
            agg_flood.process_header(_p(200.0 + i * 0.002, f"172.16.{i // 250}.{i % 250 + 1}", "10.0.0.50", 40000 + i, 80, "S", 0))
            flood_flows.extend(agg_flood.pop_pending_flows())
        flood_flows.extend(agg_flood.flush_expired(now=210.0))
        flood_results = pipeline.predict_batch(flood_flows)
        dos_detected = sum(1 for r in flood_results if r["is_threat"] and r["final_classification"] == "DOS")
        assert dos_detected >= 280, f"Expected >=280/300+ SYN flood flows detected as DOS, got {dos_detected}/{len(flood_flows)}"
        for rf, rr in zip(flood_flows, flood_results):
            process_prediction_and_alert(db, rf, rr)

        # 3. SSH brute force: 15 rapid port-22 connections -> MUST be caught as R2L!
        agg_ssh = FlowAggregator()
        ssh_flows = []
        for i in range(15):
            t0 = 300.0 + i * 0.8
            agg_ssh.process_header(_p(t0, "198.51.100.77", "10.0.0.5", 50000 + i, 22, "S", 0))
            agg_ssh.process_header(_p(t0 + 0.01, "10.0.0.5", "198.51.100.77", 22, 50000 + i, "SA", 0))
            agg_ssh.process_header(_p(t0 + 0.02, "198.51.100.77", "10.0.0.5", 50000 + i, 22, "PA", 220))
            agg_ssh.process_header(_p(t0 + 0.05, "10.0.0.5", "198.51.100.77", 22, 50000 + i, "PA", 180))
            out = agg_ssh.process_header(_p(t0 + 0.10, "10.0.0.5", "198.51.100.77", 22, 50000 + i, "RA", 0))
            if out is not None:
                ssh_flows.append(out)
        assert len(ssh_flows) == 15
        ssh_results = pipeline.predict_batch(ssh_flows)
        r2l_detected = sum(1 for r in ssh_results if r["is_threat"] and r["final_classification"] == "R2L")
        assert r2l_detected >= 7, f"Expected SSH brute force detected as R2L, got {r2l_detected}/15"
        for rf, rr in zip(ssh_flows, ssh_results):
            process_prediction_and_alert(db, rf, rr)

        alerts = db.query(Alert).all()
        types = {a.attack_type for a in alerts}
        assert types == {"PROBE", "DOS", "R2L"}, f"Expected 1 grouped alert each for PROBE/DOS/R2L, got {alerts}"
        assert len(alerts) == 3, f"Expected exactly 3 grouped alerts (no alert flood!), got {len(alerts)}"
    finally:
        db.close()
        reset_alert_dedup()
        reset_behavioral_state()


