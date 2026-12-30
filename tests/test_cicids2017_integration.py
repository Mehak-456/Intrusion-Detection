"""
Tests for CICIDS2017 Kaggle-to-local integration, labeling safeguards, time-block splitting,
per-class FPR metrics, risk engine class coverage, and safe model switching.
All file writes use pytest's isolated `tmp_path`.
"""

import json
import os
import zipfile

import numpy as np
import pandas as pd
import pytest

from app.config.settings import Settings
from app.ml.pipeline import hybrid_decide
from app.packet_capture.flow_aggregator import FlowAggregator
from app.preprocessing.preprocessor import FLOW_OBSERVABLE_FEATURES
from app.services.risk_engine import calculate_risk_score
from scripts.manage_models import (
    REQUIRED_FILES,
    backup_models,
    import_bundle_zip,
    switch_model_dir,
)
from training.cicids2017_utils import (
    CICIDS2017_CLASSES,
    compute_multiclass_metrics,
    label_flows_from_csv,
    map_cicids2017_label,
    map_ctu_high_level_label,
    summarize_ctu_idseval6_results,
    time_block_split,
)


def test_flow_aggregator_emits_timestamps_outside_model_features():
    agg = FlowAggregator(ignore_ports=set())
    base_ts = 1500000000.0
    for ts, src, sp, dst, dp, flg in [
        (base_ts, "10.0.0.1", 50000, "10.0.0.2", 80, "S"),
        (base_ts + 0.1, "10.0.0.2", 80, "10.0.0.1", 50000, "SA"),
        (base_ts + 0.2, "10.0.0.1", 50000, "10.0.0.2", 80, "FA"),
        (base_ts + 0.3, "10.0.0.2", 80, "10.0.0.1", 50000, "FA"),
    ]:
        res = agg.process_header({
            "timestamp": ts,
            "src_ip": src,
            "dst_ip": dst,
            "src_port": sp,
            "dst_port": dp,
            "protocol": "tcp",
            "tcp_flags": flg,
            "pkt_len": 100,
        })
    assert res is not None
    assert res["start_time"] == base_ts
    assert res["last_seen"] == pytest.approx(base_ts + 0.3)
    assert "start_time" not in FLOW_OBSERVABLE_FEATURES
    assert "last_seen" not in FLOW_OBSERVABLE_FEATURES


def test_cicids2017_9_class_mapping_and_quirks():
    assert map_cicids2017_label("BENIGN") == "normal"
    assert map_cicids2017_label("DoS GoldenEye") == "dos"
    assert map_cicids2017_label("DoS Hulk") == "dos"
    assert map_cicids2017_label("DoS Slowhttptest") == "dos"
    assert map_cicids2017_label("DoS slowloris") == "dos"
    assert map_cicids2017_label("DDoS") == "ddos"
    assert map_cicids2017_label("PortScan") == "portscan"
    assert map_cicids2017_label("FTP-Patator") == "bruteforce"
    assert map_cicids2017_label("SSH-Patator") == "bruteforce"
    assert map_cicids2017_label("Web Attack \ufffd Brute Force") == "webattack"
    assert map_cicids2017_label("Web Attack \u2013 XSS") == "webattack"
    assert map_cicids2017_label("Web Attack - Sql Injection") == "webattack"
    assert map_cicids2017_label("Bot") == "botnet"
    assert map_cicids2017_label("Infiltration") == "infiltration"
    assert map_cicids2017_label("Heartbleed") == "heartbleed"
    # Unknown label must NOT silently map to normal
    assert map_cicids2017_label("mystery_attack") is None
    assert len(CICIDS2017_CLASSES) == 9


def test_label_flows_never_silently_marks_unmatched_or_conflict_as_normal():
    flows = [
        # Reverse 5-tuple match -> portscan
        {"src_ip": "10.0.0.2", "dst_ip": "10.0.0.1", "src_port": 80, "dst_port": 50000, "protocol_type": "tcp", "start_time": 1000.0, "last_seen": 1001.0},
        # Unmatched 5-tuple -> MUST be excluded
        {"src_ip": "10.0.0.9", "dst_ip": "10.0.0.8", "src_port": 1234, "dst_port": 443, "protocol_type": "tcp", "start_time": 1000.0, "last_seen": 1002.0},
        # Ambiguous multi-label conflict inside time window -> MUST be excluded
        {"src_ip": "10.0.0.3", "dst_ip": "10.0.0.4", "src_port": 5555, "dst_port": 80, "protocol_type": "tcp", "start_time": 1000.0, "last_seen": 1005.0},
        # Outside time window -> MUST be excluded
        {"src_ip": "10.0.0.5", "dst_ip": "10.0.0.6", "src_port": 4444, "dst_port": 22, "protocol_type": "tcp", "start_time": 5000.0, "last_seen": 5001.0},
    ]
    labels_df = pd.DataFrame([
        {"Source IP": "10.0.0.1", "Destination IP": "10.0.0.2", "Source Port": 50000, "Destination Port": 80, "Protocol": 6, "Timestamp": 1000.5, "Label": "PortScan"},
        {"Source IP": "10.0.0.3", "Destination IP": "10.0.0.4", "Source Port": 5555, "Destination Port": 80, "Protocol": 6, "Timestamp": 1001.0, "Label": "BENIGN"},
        {"Source IP": "10.0.0.3", "Destination IP": "10.0.0.4", "Source Port": 5555, "Destination Port": 80, "Protocol": 6, "Timestamp": 1002.0, "Label": "DoS Hulk"},
        {"Source IP": "10.0.0.5", "Destination IP": "10.0.0.6", "Source Port": 4444, "Destination Port": 22, "Protocol": 6, "Timestamp": 1000.0, "Label": "SSH-Patator"},
    ])
    labeled, report = label_flows_from_csv(flows, labels_df, time_tolerance_sec=30.0)
    assert len(labeled) == 1
    assert labeled[0]["label"] == "portscan"
    assert report["matched_flows"] == 1
    assert report["ambiguous_conflict_excluded"] == 1
    assert report["unmatched_excluded"] == 2
    assert report["unmatched_no_5tuple"] == 1
    assert report["unmatched_outside_time_window"] == 1


def test_time_block_split_has_no_leakage():
    rows = [{"day": "monday", "start_time": float(i * 10), "label": "normal"} for i in range(100)]
    df = pd.DataFrame(rows)
    tr, va, te, summary = time_block_split(df, time_col="start_time", group_col="day", gap_seconds=20.0)
    assert tr["start_time"].max() < va["start_time"].min()
    assert va["start_time"].max() < te["start_time"].min()
    assert summary["gap_dropped_total"] > 0


def test_multiclass_metrics_include_per_class_fpr():
    y_true = [0, 0, 0, 1, 1, 2]
    y_pred = [0, 0, 1, 1, 1, 0]
    m = compute_multiclass_metrics(y_true, y_pred, ["normal", "dos", "portscan"], model_name="xgb")
    assert set(m["per_class"].keys()) == {"normal", "dos", "portscan"}
    # Class 'dos' has 1 FP (from normal) and 3 TN (2 normal + 1 portscan) -> FPR = 0.25
    assert m["per_class"]["dos"]["false_positive_rate"] == pytest.approx(0.25)
    assert m["per_class"]["normal"]["precision"] == pytest.approx(2 / 3, abs=1e-4)


def test_ctu_label_mapping_excludes_background():
    assert map_ctu_high_level_label("Benign") == "normal"
    assert map_ctu_high_level_label("Malicious") == "malicious"
    assert map_ctu_high_level_label("Background") is None
    assert map_ctu_high_level_label("") is None


def test_ctu_summary_lists_unrecognized_behaviors():
    flows = [
        {"label": "normal", "detailed_label": "Benign-Web"},
        {"label": "malicious", "detailed_label": "C&C-Beaconing"},
        {"label": "malicious", "detailed_label": "HorizontalPortScan"},
    ]
    preds = [
        {"is_threat": False, "rf_prediction": "normal", "autoencoder_mse": 0.001, "autoencoder_threshold": 0.01, "is_zero_day": False, "final_classification": "normal"},
        {"is_threat": False, "rf_prediction": "normal", "autoencoder_mse": 0.005, "autoencoder_threshold": 0.01, "is_zero_day": False, "final_classification": "normal"},
        {"is_threat": True, "rf_prediction": "portscan", "autoencoder_mse": 0.05, "autoencoder_threshold": 0.01, "is_zero_day": False, "final_classification": "PORTSCAN"},
    ]
    res = summarize_ctu_idseval6_results(flows, preds, unrecognized_threshold=0.50)
    assert res["tuned_on_ctu"] is False
    assert [u["behavior"] for u in res["unrecognized_behaviors"]] == ["C&C-Beaconing"]


def test_risk_engine_and_hybrid_decide_support_cicids_classes():
    for cls in CICIDS2017_CLASSES:
        r = calculate_risk_score(cls, rf_confidence=0.9, ae_mse=0.02, ae_threshold=0.01, dst_port=80, src_bytes=5000)
        if cls == "normal":
            assert r["severity"] == "Low"
            assert r["risk_score"] <= 30.0
        else:
            assert r["risk_score"] > 30.0

    verdict, is_threat, _ = hybrid_decide(
        rf_label="normal",
        rf_confidence=0.6,
        ae_is_anomaly=False,
        class_probabilities={"normal": 0.6, "heartbleed": 0.4},
        class_thresholds={"heartbleed": 0.3},
    )
    assert verdict == "HEARTBLEED"
    assert is_threat is True


def test_manage_models_backup_import_and_switch(tmp_path):
    # Prepare fake legacy models/
    legacy = tmp_path / "models"
    legacy.mkdir()
    for fn in REQUIRED_FILES:
        (legacy / fn).write_bytes(b"legacy-" + fn.encode())
    (tmp_path / ".env").write_text("SECRET_KEY=test\nMODEL_DIR=models\n", encoding="utf-8")

    bdir = backup_models(base_dir=str(tmp_path))
    assert os.path.isdir(bdir)
    for fn in REQUIRED_FILES:
        assert (tmp_path / "models_backup" / fn).exists()

    # Build a valid bundle zip
    good_zip = tmp_path / "bundle.zip"
    with zipfile.ZipFile(good_zip, "w") as zf:
        for fn in REQUIRED_FILES:
            zf.writestr(f"models_cicids2017/{fn}", f"new-{fn}")
        zf.writestr("reports/metrics_cicids2017.json", json.dumps({"dataset": "CICIDS2017"}))

    res = import_bundle_zip(str(good_zip), base_dir=str(tmp_path))
    assert sorted(res["models"]) == sorted(REQUIRED_FILES)
    assert res["reports"] == ["metrics_cicids2017.json"]

    switch_model_dir("models_cicids2017", base_dir=str(tmp_path))
    assert "MODEL_DIR=models_cicids2017" in (tmp_path / ".env").read_text(encoding="utf-8")

    # Reject zip-slip traversal
    evil_zip = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil_zip, "w") as zf:
        zf.writestr("../../outside.txt", "bad")
    with pytest.raises(ValueError):
        import_bundle_zip(str(evil_zip), base_dir=str(tmp_path))


def test_settings_resolves_cicids2017_report(tmp_path):
    rep_dir = tmp_path / "reports"
    rep_dir.mkdir()
    (rep_dir / "metrics_cicids2017.json").write_text("{}", encoding="utf-8")
    (rep_dir / "metrics_summary.json").write_text("{}", encoding="utf-8")
    s = Settings(
        SECRET_KEY="test-key",
        BASE_DIR=str(tmp_path),
        MODEL_DIR="models_cicids2017",
        REPORT_DIR=str(rep_dir),
        METRICS_REPORT="",
    )
    assert os.path.basename(s.resolved_metrics_report_path) == "metrics_cicids2017.json"
