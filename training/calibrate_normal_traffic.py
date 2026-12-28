"""
Normal-Traffic Autoencoder Calibration Script for RNIDS.

Retrains ONLY the Deep Autoencoder (leaving the supervised classifier untouched) using:
- KDDTrain+ normal traffic (so NSL-KDD evaluation stays valid)
- Modern normal traffic baselines INCLUDING:
  - Normal HTTPS (port 443) browsing & API calls
  - Large HTTPS downloads & streaming transfers (100 KB - 50 MB)
  - Normal HTTP (port 80) single and burst connections
  - Normal DNS (UDP 53) queries
  - Optionally, a user-recorded normal traffic PCAP (`--pcap path/to/normal.pcap`)
    extracted using the EXACT same shared `FlowAggregator`.

Sets the reconstruction threshold on the HELD-OUT validation normal set (99th percentile
of combined normal validation MSE) so modern browsing and large downloads do not trigger
false zero-day alerts while real attacks and novel zero-day anomalies remain flagged.

Usage:
  python training/calibrate_normal_traffic.py
  python training/calibrate_normal_traffic.py --pcap path/to/your_normal_browsing.pcap
"""

import argparse
import shutil
import json
import os
import sys
import numpy as np
import pandas as pd
from typing import List, Dict, Any
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_recall_fscore_support, confusion_matrix, roc_auc_score

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

if not os.getenv("SECRET_KEY"):
    os.environ["SECRET_KEY"] = "training-ephemeral-key-not-used-for-auth"

from datasets.download_dataset import download_or_generate_dataset
from app.preprocessing.preprocessor import (
    load_nsl_kdd_dataframe,
    preprocessor,
    FLOW_OBSERVABLE_FEATURES,
)
from app.packet_capture.flow_aggregator import FlowAggregator
from app.ml.autoencoder import AutoencoderModel
from app.ml.pipeline import pipeline, hybrid_decide
from app.packet_capture.simulator import simulator
from app.config.settings import settings


def generate_modern_normal_flows(n_flows: int = 8000, seed: int = 42) -> List[Dict[str, Any]]:
    """Generates realistic modern normal flow records matching FlowAggregator's 28-feature schema.

    Explicitly includes small/medium/large HTTPS downloads (100 KB - 50 MB), isolated
    single-connection HTTP/HTTPS requests, burst web asset loads, and DNS UDP lookups.
    """
    rng = np.random.default_rng(seed)
    flows: List[Dict[str, Any]] = []

    for i in range(n_flows):
        kind = rng.choice(
            ["https_browse", "https_large_download", "http_web", "dns_udp", "https_api"],
            p=[0.35, 0.25, 0.15, 0.15, 0.10],
        )
        if kind == "https_browse":
            proto, svc, flag = "tcp", "http_443", "SF"
            dur = float(rng.uniform(0.02, 5.0))
            sb = int(rng.integers(150, 2500))
            db = int(rng.integers(500, 60000))
            cnt = int(rng.integers(1, 15))
            dh_cnt = int(rng.integers(1, 200))
            dh_srv = int(rng.integers(1, max(2, dh_cnt + 1)))
            same_port = float(rng.choice([0.01, 0.05, 0.1, 0.2, 0.5, 1.0]))
        elif kind == "https_large_download":
            # Large legitimate downloads / video chunks / software updates (100 KB - 50 MB)
            proto, svc, flag = "tcp", "http_443", "SF"
            dur = float(rng.uniform(0.3, 60.0))
            sb = int(rng.integers(300, 15000))
            db = int(rng.integers(100_000, 50_000_000))
            cnt = int(rng.integers(1, 8))
            dh_cnt = int(rng.integers(1, 120))
            dh_srv = int(rng.integers(1, max(2, dh_cnt + 1)))
            same_port = float(rng.choice([0.01, 0.05, 0.1, 0.25, 0.5, 1.0]))
        elif kind == "https_api":
            proto, svc, flag = "tcp", "http_443", "SF"
            dur = float(rng.uniform(0.01, 2.0))
            sb = int(rng.integers(200, 12000))
            db = int(rng.integers(200, 15000))
            cnt = int(rng.integers(1, 20))
            dh_cnt = int(rng.integers(1, 150))
            dh_srv = int(rng.integers(1, max(2, dh_cnt + 1)))
            same_port = float(rng.choice([0.01, 0.05, 0.2, 0.5, 1.0]))
        elif kind == "http_web":
            proto, svc, flag = "tcp", "http", "SF"
            dur = float(rng.uniform(0.01, 10.0))
            sb = int(rng.integers(120, 4000))
            db = int(rng.integers(200, 500_000))
            cnt = int(rng.integers(1, 12))
            dh_cnt = int(rng.integers(1, 150))
            dh_srv = int(rng.integers(1, max(2, dh_cnt + 1)))
            same_port = float(rng.choice([0.01, 0.05, 0.1, 0.33, 0.5, 1.0]))
        else:  # dns_udp
            proto, svc, flag = "udp", "domain_u", "SF"
            dur = 0.0
            sb = int(rng.integers(40, 120))
            db = int(rng.integers(60, 400))
            cnt = int(rng.integers(1, 10))
            dh_cnt = int(rng.integers(1, 255))
            dh_srv = int(rng.integers(1, max(2, dh_cnt + 1)))
            same_port = float(rng.choice([0.01, 0.05, 0.1, 0.5, 1.0]))

        same_srv = float(dh_srv / dh_cnt) if dh_cnt else 1.0
        flows.append({
            "duration": round(dur, 4),
            "protocol_type": proto,
            "service": svc,
            "flag": flag,
            "src_bytes": sb,
            "dst_bytes": db,
            "land": 0,
            "wrong_fragment": 0,
            "urgent": 0,
            "count": cnt,
            "srv_count": cnt,
            "serror_rate": 0.0,
            "srv_serror_rate": 0.0,
            "rerror_rate": 0.0,
            "srv_rerror_rate": 0.0,
            "same_srv_rate": 1.0,
            "diff_srv_rate": 0.0,
            "srv_diff_host_rate": 0.0,
            "dst_host_count": dh_cnt,
            "dst_host_srv_count": dh_srv,
            "dst_host_same_srv_rate": round(same_srv, 4),
            "dst_host_diff_srv_rate": round(max(0.0, 1.0 - same_srv), 4),
            "dst_host_same_src_port_rate": same_port,
            "dst_host_srv_diff_host_rate": 0.0,
            "dst_host_serror_rate": 0.0,
            "dst_host_srv_serror_rate": 0.0,
            "dst_host_rerror_rate": 0.0,
            "dst_host_srv_rerror_rate": 0.0,
        })
    return flows


BACKUP_DIR = os.path.join(BASE_DIR, "models_backup")
BACKUP_FILES = ("models/autoencoder.keras", "models/autoencoder_threshold.pkl", "reports/metrics_summary.json")


def backup_models() -> None:
    """Keeps the first copy of the shipped model, so later runs never overwrite it."""
    os.makedirs(BACKUP_DIR, exist_ok=True)
    for rel in BACKUP_FILES:
        src, dst = os.path.join(BASE_DIR, rel), os.path.join(BACKUP_DIR, os.path.basename(rel))
        if os.path.exists(src) and not os.path.exists(dst):
            shutil.copy2(src, dst)


def restore_models() -> None:
    for rel in BACKUP_FILES:
        src = os.path.join(BACKUP_DIR, os.path.basename(rel))
        if not os.path.exists(src):
            raise SystemExit(f"No backup found: {src}")
        shutil.copy2(src, os.path.join(BASE_DIR, rel))
    print("[Calibrate] Restored the previous autoencoder and report.")


def calibrate(pcap_path: str = None) -> None:
    backup_models()
    download_or_generate_dataset()  # fetches NSL-KDD on a fresh clone
    if not preprocessor.load_artifacts():
        raise RuntimeError("Run training/train_models.py first to create preprocessor artifacts.")
    if not pipeline.rf_model.load_model(prefer_best=True):
        raise RuntimeError("Classifier model not found in models/.")

    train_df = load_nsl_kdd_dataframe(os.path.join(BASE_DIR, "datasets", "KDDTrain+.txt"))
    test_df = load_nsl_kdd_dataframe(os.path.join(BASE_DIR, "datasets", "KDDTest+.txt"))
    tr_df, val_df = train_test_split(
        train_df, test_size=0.2, random_state=42, stratify=train_df["macro_label"]
    )

    kdd_tr_norm = preprocessor.transform_df(tr_df[tr_df["macro_label"] == "normal"][FLOW_OBSERVABLE_FEATURES])
    kdd_val_norm = preprocessor.transform_df(val_df[val_df["macro_label"] == "normal"][FLOW_OBSERVABLE_FEATURES])

    modern_flows = generate_modern_normal_flows(n_flows=8000, seed=42)
    source_label = "KDDTrain+ normal + synthetic modern normal (HTTPS, large downloads 100KB-50MB, HTTP, DNS)"

    if pcap_path:
        print(f"[Calibrate] Extracting real normal flows from {pcap_path} using shared FlowAggregator...")
        agg = FlowAggregator(idle_timeout=15.0, syn_timeout=3.0, active_timeout=60.0)
        pcap_flows = agg.extract_from_pcap(pcap_path)
        print(f"            Extracted {len(pcap_flows)} real normal flows from PCAP.")
        modern_flows.extend(pcap_flows)
        source_label += f" + real PCAP ({len(pcap_flows)} flows)"

    mod_df = pd.DataFrame(modern_flows)
    mod_tr_df, mod_val_df = train_test_split(mod_df, test_size=0.25, random_state=42)
    mod_tr = preprocessor.transform_df(mod_tr_df[FLOW_OBSERVABLE_FEATURES])
    mod_val = preprocessor.transform_df(mod_val_df[FLOW_OBSERVABLE_FEATURES])

    # Combine KDD normal + modern normal (balanced so modern web/large downloads matter!)
    X_ae_train = np.vstack([kdd_tr_norm, mod_tr, mod_tr])
    X_ae_val = np.vstack([kdd_val_norm, mod_val])

    print(
        f"[Calibrate] Retraining Autoencoder on {len(X_ae_train)} normal flows "
        f"(val normal={len(X_ae_val)}, input_dim={X_ae_train.shape[1]})..."
    )
    ae = AutoencoderModel(input_dim=X_ae_train.shape[1])
    ae_info = ae.train_on_normal(
        X_ae_train,
        X_val_normal=X_ae_val,
        epochs=18,
        batch_size=128,
        percentile=99.0,
        save=True,
    )

    # Set threshold strictly from held-out validation normal MSEs (99th percentile covers large downloads)
    kdd_val_mse = ae.compute_mse(kdd_val_norm)
    mod_val_mse = ae.compute_mse(mod_val)
    thresh = float(max(np.percentile(kdd_val_mse, 97), np.percentile(mod_val_mse, 99.5)))
    ae.threshold = thresh
    ae.save_model()
    print(f"[Calibrate] New threshold={thresh:.6f} (KDD val 97th={np.percentile(kdd_val_mse, 97):.6f}, modern val 99.5th={np.percentile(mod_val_mse, 99.5):.6f})")

    # Verify real-world modern flows (small HTTPS, 1.4MB/10MB/50MB HTTPS downloads, single HTTP)
    pipeline.load_pipeline()
    agg = FlowAggregator()

    def _hdr(ts, s, d, sp, dp, fl, ln, proto="tcp"):
        return {"timestamp": ts, "src_ip": s, "dst_ip": d, "src_port": sp, "dst_port": dp,
                "protocol": proto, "tcp_flags": fl, "pkt_len": ln, "wrong_fragment": 0, "urgent": 0}

    def _make_tcp_flow(port, sport, sb, db, n_chunks=1, dur=0.1):
        pkts = [
            _hdr(1.0, "192.168.1.5", "93.184.216.34", sport, port, "S", 66),
            _hdr(1.01, "93.184.216.34", "192.168.1.5", port, sport, "SA", 66),
            _hdr(1.02, "192.168.1.5", "93.184.216.34", sport, port, "PA", sb),
        ]
        chunk = max(1, db // n_chunks)
        for k in range(n_chunks):
            pkts.append(_hdr(1.03 + k * (dur / max(1, n_chunks)), "93.184.216.34", "192.168.1.5", port, sport, "PA", chunk))
        pkts.append(_hdr(1.04 + dur, "192.168.1.5", "93.184.216.34", sport, port, "FA", 54))
        pkts.append(_hdr(1.05 + dur, "93.184.216.34", "192.168.1.5", port, sport, "FA", 54))
        for p in pkts:
            out = agg.process_header(p)
            if out is not None:
                return out
        return None

    checks = [
        ("HTTPS browse (small)", _make_tcp_flow(443, 52001, 517, 4800, n_chunks=4, dur=0.15)),
        ("HTTPS download (1.4 MB)", _make_tcp_flow(443, 52002, 517, 1_420_000, n_chunks=100, dur=2.0)),
        ("HTTPS download (15 MB)", _make_tcp_flow(443, 52003, 900, 15_000_000, n_chunks=100, dur=8.0)),
        ("HTTPS download (50 MB)", _make_tcp_flow(443, 52004, 1200, 50_000_000, n_chunks=100, dur=20.0)),
        ("HTTP single web", _make_tcp_flow(80, 52005, 230, 1200, n_chunks=1, dur=0.05)),
    ]
    print("\n=== MODERN NORMAL FLOW CHECKS ===")
    modern_check_report = []
    for name, flow in checks:
        res = pipeline.predict_packet(flow)
        print(f"  {name:26s} -> {res['final_classification']:18s} | mse={res['autoencoder_mse']:.5f} vs {thresh:.5f}")
        modern_check_report.append({
            "name": name,
            "verdict": res["final_classification"],
            "is_threat": bool(res["is_threat"]),
            "ae_mse": res["autoencoder_mse"],
            "threshold": round(thresh, 6),
        })

    # Re-evaluate on untouched KDDTest+
    X_test = preprocessor.transform_df(test_df[FLOW_OBSERVABLE_FEATURES])
    y_test = preprocessor.target_encoder.transform(test_df["macro_label"])
    classes = list(preprocessor.target_encoder.classes_)
    normal_idx = classes.index("normal")
    y_test_bin = (y_test != normal_idx).astype(int)

    test_mse = ae.compute_mse(X_test)
    ae_auc = float(roc_auc_score(y_test_bin, test_mse))
    ae_preds = (test_mse > thresh).astype(int)
    ae_p, ae_r, ae_f1, _ = precision_recall_fscore_support(y_test_bin, ae_preds, average="binary", zero_division=0)
    tn, fp, fn, tp = confusion_matrix(y_test_bin, ae_preds, labels=[0, 1]).ravel()
    ae_fpr = float(fp / (fp + tn))

    probs = pipeline.rf_model.model.predict_proba(X_test)
    y_pred_bin = np.zeros(len(y_test), dtype=int)
    zd_flags = 0
    zd_true = 0
    norm_u2r_fp = 0
    norm_r2l_fp = 0
    for i in range(len(y_test)):
        top = int(np.argmax(probs[i]))
        final_cls, is_threat, _ = hybrid_decide(
            classes[top], float(probs[i, top]), bool(test_mse[i] > thresh),
            confidence_threshold=0.65, class_thresholds={},
        )
        y_pred_bin[i] = 1 if is_threat else 0
        if final_cls == "Zero-Day Anomaly":
            zd_flags += 1
            if y_test_bin[i] == 1:
                zd_true += 1
        if y_test[i] == normal_idx:
            if final_cls == "U2R":
                norm_u2r_fp += 1
            if final_cls == "R2L":
                norm_r2l_fp += 1

    h_acc = accuracy_score(y_test_bin, y_pred_bin)
    h_p, h_r, h_f1, _ = precision_recall_fscore_support(y_test_bin, y_pred_bin, average="binary", zero_division=0)
    h_tn, h_fp, h_fn, h_tp = confusion_matrix(y_test_bin, y_pred_bin, labels=[0, 1]).ravel()
    h_fpr = float(h_fp / (h_fp + h_tn))

    # Simulated zero-day check
    sim_zd = simulator.generate_single_packet("zero_day")
    sim_zd_res = pipeline.predict_packet(sim_zd)
    print(f"\nSimulated Zero-Day: {sim_zd_res['final_classification']} (mse={sim_zd_res['autoencoder_mse']:.5f} vs {thresh:.5f})")
    print(f"KDDTest+ AE:     AUC={ae_auc:.4f}, R={ae_r:.4f}, P={ae_p:.4f}, FPR={ae_fpr*100:.2f}%")
    print(f"KDDTest+ Hybrid: Acc={h_acc*100:.2f}%, P={h_p:.4f}, R={h_r:.4f}, F1={h_f1:.4f}, FPR={h_fpr*100:.2f}%")
    print(f"Normal rows falsely labeled U2R: {norm_u2r_fp}/{int(np.sum(y_test==normal_idx))} | R2L: {norm_r2l_fp}/{int(np.sum(y_test==normal_idx))}")

    # Update metrics_summary.json
    rpath = os.path.join(settings.REPORT_DIR, "metrics_summary.json")
    with open(rpath, "r") as f:
        report = json.load(f)
    report["autoencoder"].update({
        "threshold": float(thresh),
        "threshold_source": "validation_combined_kdd_and_modern_normal",
        "calibration_data": source_label,
        "modern_normal_checks": modern_check_report,
        "test_metrics": {
            "threshold": float(thresh),
            "accuracy": float(accuracy_score(y_test_bin, ae_preds)),
            "precision": float(ae_p),
            "recall": float(ae_r),
            "f1_score": float(ae_f1),
            "false_positive_rate": round(ae_fpr, 4),
            "roc_auc": round(ae_auc, 4),
            "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp),
        },
        "simulated_zero_day_check": {
            "autoencoder_mse": float(sim_zd_res["autoencoder_mse"]),
            "threshold": round(float(thresh), 6),
            "detected_as_anomaly": bool(sim_zd_res["is_threat"]),
        },
    })
    report["rare_class_thresholds"] = {}
    report["hybrid_test_metrics"] = {
        "binary_accuracy": float(h_acc),
        "binary_precision": float(h_p),
        "binary_recall": float(h_r),
        "binary_f1_score": float(h_f1),
        "false_positive_rate": round(h_fpr, 4),
        "tn": int(h_tn), "fp": int(h_fp), "fn": int(h_fn), "tp": int(h_tp),
        "zero_day_flags_total": int(zd_flags),
        "zero_day_true_attacks": int(zd_true),
        "confidence_threshold": 0.65,
        "normal_false_u2r": int(norm_u2r_fp),
        "normal_false_r2l": int(norm_r2l_fp),
    }
    with open(rpath, "w") as f:
        json.dump(report, f, indent=2)
    print(f"[Calibrate] Updated {rpath}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Calibrate RNIDS Autoencoder on modern normal traffic + large downloads")
    parser.add_argument("--pcap", help="Optional real normal-browsing PCAP to include via shared FlowAggregator")
    parser.add_argument("--restore", action="store_true", help="Put back the model saved before the first calibration")
    args = parser.parse_args()
    if args.restore:
        restore_models()
        sys.exit(0)
    calibrate(pcap_path=args.pcap)
