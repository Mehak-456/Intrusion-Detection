"""
CICIDS2017 Training Script for RNIDS (Shared Flow-Extractor Path).

Supports two clean workflows so training and live capture use IDENTICAL flow features:
1. PCAP mode (recommended for 100% shared extractor parity):
   Extracts bidirectional connections from CICIDS2017 PCAP files using the exact same
   `app.packet_capture.flow_aggregator.FlowAggregator` used in live capture.
   Usage:
     python training/train_cicids2017.py --pcap path/to/capture.pcap --labels path/to/labels.csv

2. CSV mode (using CICIDS2017 MachineLearningCVE CSV exports):
   Loads all *.csv files in the provided folder, removes Inf/NaN, performs a clean
   Train/Val/Test split, trains weighted XGBoost + Deep Autoencoder, chooses thresholds
   strictly on the validation split, and writes artifacts to `models_cicids2017/`.
   Usage:
     python training/train_cicids2017.py --csv-dir path/to/MachineLearningCVE

Download CICIDS2017 from the Canadian Institute for Cybersecurity:
https://www.unb.ca/cic/datasets/ids-2017.html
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
from sklearn.metrics import accuracy_score, precision_recall_fscore_support, roc_auc_score
from sklearn.utils.class_weight import compute_sample_weight

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

if not os.getenv("SECRET_KEY"):
    os.environ["SECRET_KEY"] = "training-ephemeral-key-not-used-for-auth"

from xgboost import XGBClassifier
from app.packet_capture.flow_aggregator import FlowAggregator
from app.preprocessing.preprocessor import DataPreprocessor, FLOW_OBSERVABLE_FEATURES
from app.ml.autoencoder import AutoencoderModel


def train_from_pcap(pcap_path: str, labels_csv: str, out_dir: str) -> None:
    """Extracts flows with RNIDS's shared FlowAggregator and trains directly on them."""
    print(f"[CICIDS2017 PCAP] Extracting flows from {pcap_path} using shared FlowAggregator...")
    agg = FlowAggregator(idle_timeout=15.0, active_timeout=60.0)
    flows = agg.extract_from_pcap(pcap_path)
    df = pd.DataFrame(flows)
    labels_df = pd.read_csv(labels_csv)
    labels_df.columns = [c.strip().lower() for c in labels_df.columns]
    if "label" not in labels_df.columns or len(labels_df) != len(df):
        raise ValueError(
            f"labels_csv must contain a 'label' column matching extracted flow count ({len(df)})."
        )
    df["label"] = labels_df["label"].astype(str).str.strip().str.lower()

    tr_df, temp_df = train_test_split(df, test_size=0.3, random_state=42, stratify=df["label"])
    val_df, test_df = train_test_split(temp_df, test_size=0.5, random_state=42, stratify=temp_df["label"])

    prep = DataPreprocessor(use_observable_only=True)
    X_tr, y_tr = prep.fit_transform_df(tr_df[FLOW_OBSERVABLE_FEATURES], tr_df["label"])
    X_val = prep.transform_df(val_df[FLOW_OBSERVABLE_FEATURES])
    y_val = prep.target_encoder.transform(val_df["label"])
    X_test = prep.transform_df(test_df[FLOW_OBSERVABLE_FEATURES])
    y_test = prep.target_encoder.transform(test_df["label"])

    os.makedirs(out_dir, exist_ok=True)
    prep.save_artifacts(model_dir=out_dir)

    sw = compute_sample_weight("balanced", y_tr)
    clf = XGBClassifier(
        n_estimators=200, max_depth=6, learning_rate=0.1,
        subsample=0.8, colsample_bytree=0.8, eval_metric="mlogloss", random_state=42, n_jobs=-1
    )
    clf.fit(X_tr, y_tr, sample_weight=sw)
    joblib.dump({"name": "xgboost_cicids_pcap", "model": clf, "class_thresholds": {}}, os.path.join(out_dir, "best_classifier.pkl"))

    y_pred = clf.predict(X_test)
    acc = accuracy_score(y_test, y_pred)
    _, _, f1_m, _ = precision_recall_fscore_support(y_test, y_pred, average="macro", zero_division=0)
    print(f"[CICIDS2017 PCAP] Test Accuracy={acc*100:.2f}%, Macro-F1={f1_m:.4f}. Saved to {out_dir}")


def train_from_csv_dir(csv_dir: str, out_dir: str) -> None:
    """Trains XGBoost + Autoencoder on official CICIDS2017 MachineLearningCVE CSV files."""
    files = sorted(glob.glob(os.path.join(csv_dir, "*.csv")))
    if not files:
        raise FileNotFoundError(f"No *.csv files found in {csv_dir}")
    print(f"[CICIDS2017 CSV] Loading {len(files)} CSV file(s)...")
    dfs = []
    for path in files:
        part = pd.read_csv(path, low_memory=False)
        part.columns = [c.strip() for c in part.columns]
        dfs.append(part)
    df = pd.concat(dfs, ignore_index=True)

    label_col = "Label"
    df = df.dropna(subset=[label_col])
    X_df = df.drop(columns=[label_col]).apply(pd.to_numeric, errors="coerce")
    X_df = X_df.replace([np.inf, -np.inf], np.nan).fillna(0.0)
    y_raw = df[label_col].astype(str).str.strip()

    le = LabelEncoder()
    y = le.fit_transform(y_raw)
    X_tr, X_temp, y_tr, y_temp = train_test_split(X_df.values, y, test_size=0.3, random_state=42, stratify=y)
    X_val, X_test, y_val, y_test = train_test_split(X_temp, y_temp, test_size=0.5, random_state=42, stratify=y_temp)

    scaler = StandardScaler()
    X_tr_s = scaler.fit_transform(X_tr).astype(np.float32)
    X_val_s = scaler.transform(X_val).astype(np.float32)
    X_test_s = scaler.transform(X_test).astype(np.float32)

    sw = compute_sample_weight("balanced", y_tr)
    clf = XGBClassifier(
        n_estimators=200, max_depth=6, learning_rate=0.1,
        subsample=0.8, colsample_bytree=0.8, eval_metric="mlogloss", random_state=42, n_jobs=-1
    )
    clf.fit(X_tr_s, y_tr, sample_weight=sw)

    benign_idx = int(le.transform(["BENIGN"])[0]) if "BENIGN" in le.classes_ else 0
    ae = AutoencoderModel(input_dim=X_tr_s.shape[1])
    ae.train_on_normal(
        X_tr_s[y_tr == benign_idx],
        X_val_normal=X_val_s[y_val == benign_idx],
        epochs=15, batch_size=256, save=True, model_dir=out_dir,
    )

    os.makedirs(out_dir, exist_ok=True)
    joblib.dump(scaler, os.path.join(out_dir, "scaler.pkl"))
    joblib.dump(le, os.path.join(out_dir, "target_encoder.pkl"))
    joblib.dump(list(X_df.columns), os.path.join(out_dir, "feature_names.pkl"))
    joblib.dump({"name": "xgboost_cicids2017", "model": clf}, os.path.join(out_dir, "best_classifier.pkl"))

    y_pred = clf.predict(X_test_s)
    acc = accuracy_score(y_test, y_pred)
    _, _, f1_m, _ = precision_recall_fscore_support(y_test, y_pred, average="macro", zero_division=0)
    t_mse = ae.compute_mse(X_test_s)
    auc = roc_auc_score((y_test != benign_idx).astype(int), t_mse)
    report = {
        "dataset": "CICIDS2017",
        "num_features": int(X_tr_s.shape[1]),
        "classes": list(le.classes_),
        "test_accuracy": float(acc),
        "test_macro_f1": float(f1_m),
        "autoencoder_test_roc_auc": float(auc),
        "autoencoder_threshold": float(ae.threshold),
    }
    with open(os.path.join(out_dir, "metrics_cicids2017.json"), "w") as f:
        json.dump(report, f, indent=2)
    print(f"[CICIDS2017 CSV] Test Acc={acc*100:.2f}%, Macro-F1={f1_m:.4f}, AE AUC={auc:.4f}. Saved to {out_dir}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train RNIDS on CICIDS2017 (shared FlowAggregator PCAP or CSV mode)")
    parser.add_argument("--pcap", help="Path to CICIDS2017 PCAP file")
    parser.add_argument("--labels", help="CSV containing aligned 'label' column for PCAP mode")
    parser.add_argument("--csv-dir", help="Directory containing CICIDS2017 MachineLearningCVE CSV files")
    parser.add_argument("--out-dir", default=os.path.join(BASE_DIR, "models_cicids2017"))
    args = parser.parse_args()

    if args.pcap and args.labels:
        train_from_pcap(args.pcap, args.labels, args.out_dir)
    elif args.csv_dir:
        train_from_csv_dir(args.csv_dir, args.out_dir)
    else:
        parser.error("Provide either (--pcap and --labels) or --csv-dir.")
