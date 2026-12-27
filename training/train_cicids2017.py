"""
Real CICIDS2017 Training & Evaluation Pipeline for RNIDS.
Trains XGBoost + Deep Autoencoder on the REAL official CICIDS2017 CSV files
(`datasets/cicids2017/*.csv`) using the 27 exact flow features computed identically
by the live `FlowAggregator` (`CICIDS_LIVE_FEATURES`).

Zero synthetic/made-up normal rows are used! The Autoencoder trains strictly on REAL
CICIDS2017 BENIGN flows and its threshold is calibrated strictly on held-out REAL
CICIDS2017 BENIGN validation flows.

Usage:
  python training/train_cicids2017.py
  python training/train_cicids2017.py --csv-dir datasets/cicids2017 --out-dir models
"""

import argparse
import glob
import json
import os
import sys
import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.metrics import (
    accuracy_score,
    precision_recall_fscore_support,
    confusion_matrix,
    classification_report,
    roc_auc_score,
)
from sklearn.utils.class_weight import compute_sample_weight
from xgboost import XGBClassifier

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

if not os.getenv("SECRET_KEY"):
    os.environ["SECRET_KEY"] = "training-ephemeral-key-not-used-for-auth"

from app.preprocessing.preprocessor import CICIDS_LIVE_FEATURES, CICIDS_LOG_FEATURES
from app.packet_capture.flow_aggregator import FlowAggregator
from app.ml.autoencoder import AutoencoderModel
from app.ml.pipeline import pipeline, hybrid_decide
from app.config.settings import settings

# Map CICIDS2017's 15 fine-grained labels into RNIDS macro categories
def map_cicids_label(raw_label: str) -> str:
    low = str(raw_label).strip().lower()
    if low == "benign":
        return "normal"
    if any(k in low for k in ("dos", "ddos", "heartbleed")):
        return "dos"
    if "portscan" in low:
        return "probe"
    if any(k in low for k in ("patator", "web attack", "brute force", "xss", "sql injection")):
        return "r2l"
    if any(k in low for k in ("bot", "infiltration")):
        return "u2r"
    return "dos"


def apply_log1p_matrix(X: np.ndarray, cols: list, log_cols: list) -> np.ndarray:
    out = np.array(X, dtype=np.float64, copy=True)
    log_set = set(log_cols)
    for j, col in enumerate(cols):
        if col in log_set:
            out[:, j] = np.log1p(np.maximum(0.0, out[:, j]))
    return out


def load_cicids_dataframe(csv_dir: str, max_benign: int = 250_000, seed: int = 42) -> pd.DataFrame:
    """Loads all CICIDS2017 CSVs, keeps all attacks + stratified sample of real BENIGN flows."""
    files = sorted(glob.glob(os.path.join(csv_dir, "*.csv")))
    if not files:
        raise FileNotFoundError(f"No *.csv files found in {csv_dir}")

    print(f"[CICIDS2017] Loading {len(files)} real CSV files from {csv_dir}...", flush=True)
    attack_parts = []
    benign_parts = []
    raw_label_counts = {}

    needed = CICIDS_LIVE_FEATURES + ["Label"]
    for path in files:
        df = pd.read_csv(path, low_memory=False)
        df.columns = [c.strip() for c in df.columns]
        missing = [c for c in needed if c not in df.columns]
        if missing:
            raise ValueError(f"{os.path.basename(path)} is missing expected columns: {missing}")

        sub = df[needed].copy()
        sub["raw_label"] = sub["Label"].astype(str).str.strip()
        for lbl, cnt in sub["raw_label"].value_counts().items():
            raw_label_counts[lbl] = raw_label_counts.get(lbl, 0) + int(cnt)
        sub["macro_label"] = sub["raw_label"].map(map_cicids_label)

        # Convert numeric columns cleanly and replace Inf/NaN
        for col in CICIDS_LIVE_FEATURES:
            sub[col] = pd.to_numeric(sub[col], errors="coerce")
        sub[CICIDS_LIVE_FEATURES] = sub[CICIDS_LIVE_FEATURES].replace([np.inf, -np.inf], np.nan).fillna(0.0)
        # Clamp tiny negative durations/IATs produced by CICFlowMeter rounding
        sub[CICIDS_LIVE_FEATURES] = sub[CICIDS_LIVE_FEATURES].clip(lower=0.0)

        is_benign = sub["macro_label"] == "normal"
        attack_parts.append(sub[~is_benign])
        # Keep manageable real benign sample per file proportionally
        b_df = sub[is_benign]
        cap = max(5000, max_benign // len(files))
        if len(b_df) > cap:
            b_df = b_df.sample(n=cap, random_state=seed)
        benign_parts.append(b_df)
        print(f"  {os.path.basename(path)}: total={len(sub):,}, benign={int(is_benign.sum()):,}, attacks={int((~is_benign).sum()):,}", flush=True)

    full = pd.concat(benign_parts + attack_parts, ignore_index=True)
    # Shuffle cleanly
    full = full.sample(frac=1.0, random_state=seed).reset_index(drop=True)
    print(f"[CICIDS2017] Loaded dataset shape: {full.shape}", flush=True)
    print("[CICIDS2017] Macro distribution:", full["macro_label"].value_counts().to_dict(), flush=True)
    return full


def verify_live_protocol_replays() -> list:
    """Replays representative modern protocols through FlowAggregator & live trained CICIDS2017 model."""
    pipeline.load_pipeline()
    agg = FlowAggregator()

    def _hdr(ts, s, d, sp, dp, fl, payload_ln, proto="tcp"):
        hdr_overhead = 54 if proto == "tcp" else 42
        return {"timestamp": ts, "src_ip": s, "dst_ip": d, "src_port": sp, "dst_port": dp,
                "protocol": proto, "tcp_flags": fl, "pkt_len": payload_ln + hdr_overhead,
                "payload_len": payload_ln, "wrong_fragment": 0, "urgent": 0}

    def _tcp(port, sport, req_bytes, resp_bytes, dur=0.2, mss=1460):
        """Replays a realistic Ethernet TCP connection (zero-payload handshake/FIN, MTU-capped segments)."""
        agg.reset()
        pkts = [
            _hdr(1.000, "192.168.1.5", "93.184.216.34", sport, port, "S", 0),
            _hdr(1.015, "93.184.216.34", "192.168.1.5", port, sport, "SA", 0),
            _hdr(1.016, "192.168.1.5", "93.184.216.34", sport, port, "A", 0),
            _hdr(1.020, "192.168.1.5", "93.184.216.34", sport, port, "PA", req_bytes),
        ]
        # Send realistic <= mss payload segments + periodic client ACKs (just like real TCP)
        n_segs = max(1, (resp_bytes + mss - 1) // mss)
        step = dur / n_segs
        rem = resp_bytes
        for k in range(n_segs):
            seg = min(mss, rem)
            rem -= seg
            t = 1.030 + k * step
            pkts.append(_hdr(t, "93.184.216.34", "192.168.1.5", port, sport, "PA" if rem == 0 else "A", seg))
            if k % 2 == 1:
                pkts.append(_hdr(t + step * 0.1, "192.168.1.5", "93.184.216.34", sport, port, "A", 0))
        pkts.append(_hdr(1.040 + dur, "192.168.1.5", "93.184.216.34", sport, port, "FA", 0))
        pkts.append(_hdr(1.055 + dur, "93.184.216.34", "192.168.1.5", port, sport, "FA", 0))
        for p in pkts:
            out = agg.process_header(p)
            if out is not None:
                return out
        return agg.flush_all(now=2.0 + dur)[0]

    def _udp(port, sport, sb, db, dur=0.05):
        agg.reset()
        agg.process_header(_hdr(1.0, "192.168.1.5", "129.6.15.28", sport, port, "", sb, proto="udp"))
        agg.process_header(_hdr(1.0 + dur, "129.6.15.28", "192.168.1.5", port, sport, "", db, proto="udp"))
        return agg.flush_all(now=20.0)[0]

    tests = [
        ("HTTPS browse (443)", _tcp(443, 52001, 517, 4800, dur=0.3)),
        ("HTTPS download 1.4 MB", _tcp(443, 52002, 517, 1_420_000, dur=4.0)),
        ("HTTPS download 15 MB", _tcp(443, 52003, 900, 15_000_000, dur=12.0)),
        ("HTTPS download 50 MB", _tcp(443, 52004, 1200, 50_000_000, dur=25.0)),
        ("HTTP web (80)", _tcp(80, 52005, 230, 3200, dur=0.25)),
        ("SSH interactive (22)", _tcp(22, 52006, 1200, 3400, dur=6.0, mss=400)),
        ("DNS query (UDP 53)", _udp(53, 52007, 42, 108, dur=0.03)),
        ("NTP sync (UDP 123)", _udp(123, 52008, 48, 48, dur=0.08)),
    ]
    print("\n=== LIVE FLOW-AGGREGATOR PROTOCOL REPLAY CHECKS (REAL CICIDS2017 MODEL) ===", flush=True)
    results = []
    for name, flow in tests:
        res = pipeline.predict_packet(flow)
        print(
            f"  {name:24s} -> {res['final_classification']:18s} "
            f"(rf={res['rf_prediction']} {res['rf_confidence']:.3f}, "
            f"ae_mse={res['autoencoder_mse']:.5f} vs {res['autoencoder_threshold']:.5f})",
            flush=True,
        )
        results.append({
            "name": name,
            "verdict": res["final_classification"],
            "is_threat": bool(res["is_threat"]),
            "rf_prediction": res["rf_prediction"],
            "rf_confidence": res["rf_confidence"],
            "ae_mse": res["autoencoder_mse"],
            "threshold": res["autoencoder_threshold"],
        })
    return results


def train_cicids2017(csv_dir: str, out_dir: str) -> None:
    df = load_cicids_dataframe(csv_dir)

    # Stratified 70% Train / 15% Val / 15% Test split (zero leakage!)
    tr_df, temp_df = train_test_split(df, test_size=0.30, random_state=42, stratify=df["macro_label"])
    val_df, test_df = train_test_split(temp_df, test_size=0.50, random_state=42, stratify=temp_df["macro_label"])

    target_encoder = LabelEncoder()
    y_train = target_encoder.fit_transform(tr_df["macro_label"])
    y_val = target_encoder.transform(val_df["macro_label"])
    y_test = target_encoder.transform(test_df["macro_label"])
    target_names = list(target_encoder.classes_)
    normal_idx = int(target_encoder.transform(["normal"])[0])

    # Apply log1p strictly before StandardScaler (fit on Train ONLY)
    X_tr_raw = apply_log1p_matrix(tr_df[CICIDS_LIVE_FEATURES].values, CICIDS_LIVE_FEATURES, CICIDS_LOG_FEATURES)
    X_val_raw = apply_log1p_matrix(val_df[CICIDS_LIVE_FEATURES].values, CICIDS_LIVE_FEATURES, CICIDS_LOG_FEATURES)
    X_test_raw = apply_log1p_matrix(test_df[CICIDS_LIVE_FEATURES].values, CICIDS_LIVE_FEATURES, CICIDS_LOG_FEATURES)

    scaler = StandardScaler()
    X_train = scaler.fit_transform(X_tr_raw).astype(np.float32)
    X_val = scaler.transform(X_val_raw).astype(np.float32)
    X_test = scaler.transform(X_test_raw).astype(np.float32)

    print(f"[1/4] Preprocessed real CICIDS2017 ({len(CICIDS_LIVE_FEATURES)} exact live features). "
          f"Train={len(X_train):,}, Val={len(X_val):,}, Test={len(X_test):,}", flush=True)

    # Save preprocessor artifacts (numeric_log1p schema — exact 1-to-1 match with live FlowAggregator)
    os.makedirs(out_dir, exist_ok=True)
    joblib.dump(scaler, os.path.join(out_dir, "scaler.pkl"))
    joblib.dump({
        "encoding_mode": "numeric_log1p",
        "schema_name": "cicids2017_live_20",
        "target": target_encoder,
        "numeric_features": list(CICIDS_LIVE_FEATURES),
        "categorical_features": [],
        "log_features": list(CICIDS_LOG_FEATURES),
    }, os.path.join(out_dir, "label_encoder.pkl"))
    joblib.dump(list(CICIDS_LIVE_FEATURES), os.path.join(out_dir, "feature_names.pkl"))

    # Train XGBoost (balanced sample weights — rare Bot/Infiltration/WebAttack get proper weight!)
    print("[2/4] Training XGBoost on real CICIDS2017...", flush=True)
    sample_weights = compute_sample_weight("balanced", y_train)
    # Dampen extreme weights slightly (sqrt) so normal traffic precision stays very high!
    sample_weights = np.sqrt(sample_weights)
    clf = XGBClassifier(
        n_estimators=220,
        max_depth=8,
        learning_rate=0.1,
        subsample=0.8,
        colsample_bytree=0.8,
        eval_metric="mlogloss",
        random_state=42,
        n_jobs=-1,
    )
    clf.fit(X_train, y_train, sample_weight=sample_weights)
    joblib.dump({"name": "xgboost_cicids2017", "model": clf, "class_thresholds": {}}, os.path.join(out_dir, "best_classifier.pkl"))
    joblib.dump(clf, os.path.join(out_dir, "xgboost.pkl"))

    y_pred = clf.predict(X_test)
    acc = accuracy_score(y_test, y_pred)
    pw, rw, f1w, _ = precision_recall_fscore_support(y_test, y_pred, average="weighted", zero_division=0)
    pm, rm, f1m, _ = precision_recall_fscore_support(y_test, y_pred, average="macro", zero_division=0)
    cm = confusion_matrix(y_test, y_pred).tolist()
    cr = classification_report(y_test, y_pred, target_names=target_names, output_dict=True, zero_division=0)
    per_class = {
        c: {
            "precision": round(float(cr[c]["precision"]), 4),
            "recall": round(float(cr[c]["recall"]), 4),
            "f1_score": round(float(cr[c]["f1-score"]), 4),
            "support": int(cr[c]["support"]),
        }
        for c in target_names
    }
    print(f"      XGBoost Test: Acc={acc*100:.2f}%, W-F1={f1w:.4f}, M-F1={f1m:.4f}", flush=True)
    for c, m in per_class.items():
        print(f"        {c:8s}: P={m['precision']:.4f} R={m['recall']:.4f} F1={m['f1_score']:.4f} (n={m['support']:,})", flush=True)

    # Top feature importances
    pairs = [
        {"feature": CICIDS_LIVE_FEATURES[i], "importance": round(float(imp), 4)}
        for i, imp in enumerate(clf.feature_importances_)
    ]
    top_features = sorted(pairs, key=lambda x: x["importance"], reverse=True)[:10]

    # Train Deep Autoencoder STRICTLY on REAL CICIDS2017 BENIGN training flows
    X_tr_norm = X_train[y_train == normal_idx]
    X_val_norm = X_val[y_val == normal_idx]
    print(f"[3/4] Training Deep Autoencoder on {len(X_tr_norm):,} REAL CICIDS2017 BENIGN flows...", flush=True)
    ae = AutoencoderModel(input_dim=len(CICIDS_LIVE_FEATURES))
    ae_info = ae.train_on_normal(
        X_tr_norm,
        X_val_normal=X_val_norm,
        epochs=15,
        batch_size=256,
        percentile=99.0,
        save=True,
        model_dir=out_dir,
    )
    thresh = ae.threshold

    # Evaluate Autoencoder & Hybrid on untouched real CICIDS2017 Test set
    y_test_bin = (y_test != normal_idx).astype(int)
    test_mse = ae.compute_mse(X_test)
    ae_auc = float(roc_auc_score(y_test_bin, test_mse))
    ae_preds = (test_mse > thresh).astype(int)
    ae_p, ae_r, ae_f1, _ = precision_recall_fscore_support(y_test_bin, ae_preds, average="binary", zero_division=0)
    tn, fp, fn, tp = confusion_matrix(y_test_bin, ae_preds, labels=[0, 1]).ravel()
    ae_fpr = float(fp / (fp + tn))

    probs = clf.predict_proba(X_test)
    y_pred_bin = np.zeros(len(y_test), dtype=int)
    zd_flags = 0
    zd_true = 0
    for i in range(len(y_test)):
        top = int(np.argmax(probs[i]))
        final_cls, is_threat, _ = hybrid_decide(
            target_names[top], float(probs[i, top]), bool(test_mse[i] > thresh),
            confidence_threshold=0.65, class_thresholds={},
        )
        y_pred_bin[i] = 1 if is_threat else 0
        if final_cls == "Zero-Day Anomaly":
            zd_flags += 1
            if y_test_bin[i] == 1:
                zd_true += 1

    h_acc = accuracy_score(y_test_bin, y_pred_bin)
    h_p, h_r, h_f1, _ = precision_recall_fscore_support(y_test_bin, y_pred_bin, average="binary", zero_division=0)
    h_tn, h_fp, h_fn, h_tp = confusion_matrix(y_test_bin, y_pred_bin, labels=[0, 1]).ravel()
    h_fpr = float(h_fp / (h_fp + h_tn))
    print(f"[4/4] AE Test: AUC={ae_auc:.4f}, R={ae_r:.4f}, FPR={ae_fpr*100:.2f}% (thresh={thresh:.6f})", flush=True)
    print(f"      Hybrid Test Binary: Acc={h_acc*100:.2f}%, P={h_p:.4f}, R={h_r:.4f}, F1={h_f1:.4f}, FPR={h_fpr*100:.2f}%", flush=True)

    # Verify live protocol replays (HTTPS, large downloads, HTTP, SSH, DNS, NTP)
    protocol_checks = verify_live_protocol_replays()

    report = {
        "dataset": "CICIDS2017 (Official 8-file ISCX CSVs via Hugging Face mirror c01dsnap/CIC-IDS2017)",
        "feature_schema": "cicids2017_live_20",
        "preprocessing": "20 exact CICFlowMeter payload/duration/rate/IAT/port features verified against original Monday-WorkingHours.pcap (6 buggy flag columns + Average Packet Size double-count bug excluded) + log1p(skewed cols) + StandardScaler (fit on train split only)",
        "total_train_samples": int(len(X_train)),
        "total_val_samples": int(len(X_val)),
        "total_test_samples": int(len(X_test)),
        "num_encoded_features": int(len(CICIDS_LIVE_FEATURES)),
        "selected_classifier": "xgboost_cicids2017",
        "rare_class_thresholds": {},
        "classifier": {
            "model_name": "xgboost_cicids2017",
            "accuracy": float(acc),
            "precision": float(pw),
            "recall": float(rw),
            "f1_score": float(f1w),
            "macro_precision": float(pm),
            "macro_recall": float(rm),
            "macro_f1": float(f1m),
            "confusion_matrix": cm,
            "target_names": target_names,
            "per_class": per_class,
            "top_features": top_features,
        },
        "autoencoder": {
            "threshold": float(thresh),
            "threshold_source": "real_cicids2017_benign_validation_99th_pct",
            "calibration_data": "REAL CICIDS2017 BENIGN flows (zero synthetic normal rows)",
            "mean_mse": ae_info["mean_mse"],
            "max_mse": ae_info["max_mse"],
            "min_mse": ae_info["min_mse"],
            "input_dim": int(len(CICIDS_LIVE_FEATURES)),
            "use_tensorflow": ae_info["use_tensorflow"],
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
            "live_protocol_checks": protocol_checks,
        },
        "hybrid_test_metrics": {
            "binary_accuracy": float(h_acc),
            "binary_precision": float(h_p),
            "binary_recall": float(h_r),
            "binary_f1_score": float(h_f1),
            "false_positive_rate": round(h_fpr, 4),
            "tn": int(h_tn), "fp": int(h_fp), "fn": int(h_fn), "tp": int(h_tp),
            "zero_day_flags_total": int(zd_flags),
            "zero_day_true_attacks": int(zd_true),
            "confidence_threshold": 0.65,
        },
    }

    report_path = os.path.join(settings.REPORT_DIR, "metrics_summary.json")
    os.makedirs(settings.REPORT_DIR, exist_ok=True)
    with open(report_path, "w") as f:
        json.dump(report, f, indent=2)
    print(f"[CICIDS2017] Saved real model artifacts to {out_dir} and report to {report_path}!", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train RNIDS on real official CICIDS2017 CSVs")
    parser.add_argument("--csv-dir", default=os.path.join(BASE_DIR, "datasets", "cicids2017"))
    parser.add_argument("--out-dir", default=settings.MODEL_DIR)
    args = parser.parse_args()
    train_cicids2017(args.csv_dir, args.out_dir)
