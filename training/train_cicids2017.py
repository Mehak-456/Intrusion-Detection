"""
CICIDS2017 Training Script for RNIDS (Shared FlowAggregator Path).

Uses the reusable helpers in `training/cicids2017_utils.py`:
- Approved 9-class attack mapping (`BENIGN` -> `normal`).
- Flow labeling by IP + port + protocol + time (NEVER silently labels unmatched flows as benign).
- Chronological time-block split with gap buffer (NO random shuffling).
- Trains Random Forest (baseline + class-weighted) and weighted XGBoost; selects best on VALIDATION.
- Trains Keras Autoencoder strictly on normal TRAINING flows; chooses threshold on normal VALIDATION flows.
- Saves the 6 required artifacts to `models_cicids2017/`:
    best_classifier.pkl, scaler.pkl, label_encoder.pkl,
    feature_names.pkl, autoencoder.keras, autoencoder_threshold.pkl

Usage (on Kaggle or cloud machine — NEVER download full CICIDS2017 PCAPs to a laptop with <10 GB free):
  python training/train_cicids2017.py --flows-parquet /kaggle/working/checkpoints/all_flows.parquet
  python training/train_cicids2017.py --pcap path/to/day.pcap --labels-csv path/to/day_labels.csv
"""

import argparse
import json
import os
import sys
from typing import Dict, Any, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import roc_auc_score
from sklearn.utils.class_weight import compute_sample_weight
from xgboost import XGBClassifier

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

if not os.getenv("SECRET_KEY"):
    os.environ["SECRET_KEY"] = "training-ephemeral-key-not-used-for-auth"

from app.packet_capture.flow_aggregator import FlowAggregator
from app.preprocessing.preprocessor import DataPreprocessor, FLOW_OBSERVABLE_FEATURES
from app.ml.autoencoder import AutoencoderModel
from app.ml.pipeline import hybrid_decide
from training.cicids2017_utils import (
    CICIDS2017_CLASSES,
    label_flows_from_csv,
    time_block_split,
    compute_multiclass_metrics,
    compute_binary_metrics,
)


def _select_ae_percentile(X_val_norm: np.ndarray, X_val_anom: np.ndarray, ae: AutoencoderModel) -> Tuple[float, int]:
    """Selects AE threshold percentile strictly on the VALIDATION set (maximizing binary F1 with FPR <= 5%)."""
    norm_mse = ae.compute_mse(X_val_norm)
    if len(X_val_anom) == 0:
        return float(np.percentile(norm_mse, 98)), 98
    anom_mse = ae.compute_mse(X_val_anom)
    y_val = np.concatenate([np.zeros(len(norm_mse), dtype=int), np.ones(len(anom_mse), dtype=int)])
    mse_val = np.concatenate([norm_mse, anom_mse])

    best_pct, best_thresh, best_f1 = 98, float(np.percentile(norm_mse, 98)), -1.0
    for pct in (95, 96, 97, 98, 99):
        thresh = float(np.percentile(norm_mse, pct))
        preds = (mse_val > thresh).astype(int)
        m = compute_binary_metrics(y_val, preds)
        if m["false_positive_rate"] <= 0.05 and m["binary_f1_score"] > best_f1:
            best_f1 = m["binary_f1_score"]
            best_pct = pct
            best_thresh = thresh
    return best_thresh, best_pct


def train_and_evaluate(
    labeled_df: pd.DataFrame,
    out_dir: str,
    report_path: str,
    label_reports: Dict[str, Any] = None,
    gap_seconds: float = 60.0,
    ae_epochs: int = 20,
) -> Dict[str, Any]:
    """Runs time-block split, trains RF & XGBoost + normal-only AE, evaluates on held-out test block."""
    if labeled_df.empty:
        raise ValueError("labeled_df is empty; cannot train.")

    if "start_time" not in labeled_df.columns:
        raise ValueError("labeled_df must include 'start_time' column for chronological time-block splitting.")

    tr_df, val_df, test_df, split_summary = time_block_split(
        labeled_df,
        time_col="start_time",
        group_col="day" if "day" in labeled_df.columns else None,
        train_frac=0.60,
        val_frac=0.20,
        gap_seconds=gap_seconds,
    )

    if tr_df.empty or val_df.empty or test_df.empty:
        raise RuntimeError(f"One or more time-block splits are empty: {split_summary}")

    prep = DataPreprocessor(use_observable_only=True)
    X_tr, y_tr = prep.fit_transform_df(tr_df[FLOW_OBSERVABLE_FEATURES], tr_df["label"])

    # Keep only rows whose label exists in training LabelEncoder (record any unseen classes loudly)
    known_classes = set(prep.target_encoder.classes_)
    unseen_val = sorted(set(val_df["label"].unique()) - known_classes)
    unseen_test = sorted(set(test_df["label"].unique()) - known_classes)
    val_eval = val_df[val_df["label"].isin(known_classes)].copy()
    test_eval = test_df[test_df["label"].isin(known_classes)].copy()

    X_val = prep.transform_df(val_eval[FLOW_OBSERVABLE_FEATURES])
    y_val = prep.target_encoder.transform(val_eval["label"])
    X_test = prep.transform_df(test_eval[FLOW_OBSERVABLE_FEATURES])
    y_test = prep.target_encoder.transform(test_eval["label"])

    target_names = [str(c) for c in prep.target_encoder.classes_]
    normal_idx = target_names.index("normal") if "normal" in target_names else None
    if normal_idx is None:
        raise RuntimeError("'normal' class is missing from training split.")

    os.makedirs(out_dir, exist_ok=True)
    prep.save_artifacts(model_dir=out_dir)

    sw_tr = compute_sample_weight("balanced", y_tr)
    candidates = {
        "rf_baseline": (
            RandomForestClassifier(n_estimators=200, max_depth=24, random_state=42, n_jobs=-1),
            None,
        ),
        "rf_class_weight": (
            RandomForestClassifier(
                n_estimators=200, max_depth=24, class_weight="balanced_subsample", random_state=42, n_jobs=-1
            ),
            None,
        ),
        "xgboost_weighted": (
            XGBClassifier(
                n_estimators=250,
                max_depth=6,
                learning_rate=0.1,
                subsample=0.8,
                colsample_bytree=0.8,
                eval_metric="mlogloss",
                random_state=42,
                n_jobs=-1,
            ),
            sw_tr,
        ),
    }

    val_comp, test_comp = {}, {}
    best_name, best_model, best_score = None, None, (-1.0, -1.0)

    for name, (clf, sw) in candidates.items():
        print(f"[Train] Fitting {name} on {len(X_tr)} training flows...")
        if sw is not None:
            clf.fit(X_tr, y_tr, sample_weight=sw)
        else:
            clf.fit(X_tr, y_tr)

        v_pred = clf.predict(X_val)
        v_metrics = compute_multiclass_metrics(y_val, v_pred, target_names, model_name=name)
        val_comp[name] = {
            "accuracy": round(v_metrics["accuracy"], 4),
            "weighted_f1": round(v_metrics["f1_score"], 4),
            "macro_f1": round(v_metrics["macro_f1"], 4),
            "per_class": v_metrics["per_class"],
        }

        t_pred = clf.predict(X_test)
        t_metrics = compute_multiclass_metrics(y_test, t_pred, target_names, model_name=name)
        test_comp[name] = t_metrics

        score = (v_metrics["macro_f1"], v_metrics["f1_score"])
        if score > best_score:
            best_score = score
            best_name = name
            best_model = clf

    # Save exact best_classifier.pkl format expected by app/ml/random_forest.py
    joblib.dump(
        {"name": best_name, "model": best_model, "class_thresholds": {}},
        os.path.join(out_dir, "best_classifier.pkl"),
    )
    selected_test = test_comp[best_name]

    # Top feature importances
    if hasattr(best_model, "feature_importances_"):
        importances = best_model.feature_importances_
        top_idx = np.argsort(importances)[::-1][:10]
        selected_test["top_features"] = [
            {"feature": str(prep.feature_names[i]), "importance": round(float(importances[i]), 4)}
            for i in top_idx
        ]

    # Autoencoder trained strictly on NORMAL training flows; threshold chosen on NORMAL validation flows
    X_tr_norm = X_tr[y_tr == normal_idx]
    X_val_norm = X_val[y_val == normal_idx]
    X_val_anom = X_val[y_val != normal_idx]

    ae = AutoencoderModel(input_dim=X_tr.shape[1])
    ae_info = ae.train_on_normal(
        X_tr_norm,
        X_val_normal=X_val_norm,
        epochs=ae_epochs,
        batch_size=256,
        percentile=98.0,
        save=False,
    )
    chosen_thresh, chosen_pct = _select_ae_percentile(X_val_norm, X_val_anom, ae)
    ae.threshold = chosen_thresh
    ae.save_model(model_dir=out_dir)

    test_mse = ae.compute_mse(X_test)
    y_test_bin = (y_test != normal_idx).astype(int)
    ae_test_bin = compute_binary_metrics(y_test_bin, (test_mse > chosen_thresh).astype(int))
    ae_test_auc = float(roc_auc_score(y_test_bin, test_mse)) if len(np.unique(y_test_bin)) > 1 else None

    # Hybrid evaluation on held-out test block
    probs_test = best_model.predict_proba(X_test)
    hyb_pred_bin = []
    zd_total = 0
    zd_true = 0
    for i in range(len(X_test)):
        probs = probs_test[i]
        m_idx = int(np.argmax(probs))
        rf_lab = target_names[m_idx]
        rf_conf = float(probs[m_idx])
        final_cls, is_threat, _ = hybrid_decide(
            rf_label=rf_lab,
            rf_confidence=rf_conf,
            ae_is_anomaly=bool(test_mse[i] > chosen_thresh),
            confidence_threshold=0.65,
            class_thresholds={},
        )
        hyb_pred_bin.append(1 if is_threat else 0)
        if final_cls == "Zero-Day Anomaly":
            zd_total += 1
            if y_test_bin[i] == 1:
                zd_true += 1

    hybrid_metrics = compute_binary_metrics(y_test_bin, hyb_pred_bin)
    hybrid_metrics["zero_day_flags_total"] = int(zd_total)
    hybrid_metrics["zero_day_true_attacks"] = int(zd_true)
    hybrid_metrics["confidence_threshold"] = 0.65

    report = {
        "dataset": "CICIDS2017 (FlowAggregator 28 features, 9-class mapping)",
        "feature_schema": prep.schema_name,
        "attack_classes": CICIDS2017_CLASSES,
        "trained_classes": target_names,
        "unseen_classes_in_val": unseen_val,
        "unseen_classes_in_test": unseen_test,
        "preprocessing": "28 live-observable flow features + log1p(duration, src_bytes, dst_bytes) + StandardScaler + OneHotEncoder (fit on train block only)",
        "split_summary": split_summary,
        "label_matching_reports": label_reports or {},
        "total_train_samples": int(len(X_tr)),
        "total_val_samples": int(len(X_val)),
        "total_test_samples": int(len(X_test)),
        "num_encoded_features": int(X_tr.shape[1]),
        "selected_classifier": best_name,
        "rare_class_thresholds": {},
        "classifier": selected_test,
        "model_comparison_validation": val_comp,
        "model_comparison_test": {
            name: {
                "accuracy": round(m["accuracy"], 4),
                "weighted_f1": round(m["f1_score"], 4),
                "macro_f1": round(m["macro_f1"], 4),
                "per_class": m["per_class"],
            }
            for name, m in test_comp.items()
        },
        "autoencoder": {
            **ae_info,
            "threshold": float(chosen_thresh),
            "selected_percentile": int(chosen_pct),
            "threshold_source": "validation_normal_split",
            "test_metrics": {
                **ae_test_bin,
                "roc_auc": round(ae_test_auc, 4) if ae_test_auc is not None else None,
            },
        },
        "hybrid_test_metrics": hybrid_metrics,
    }

    os.makedirs(os.path.dirname(report_path) or ".", exist_ok=True)
    with open(report_path, "w") as f:
        json.dump(report, f, indent=2)

    print(
        f"[CICIDS2017] Selected={best_name}, Test Acc={selected_test['accuracy']*100:.2f}%, "
        f"Macro-F1={selected_test['macro_f1']:.4f}, Hybrid F1={hybrid_metrics['binary_f1_score']:.4f}. "
        f"Saved artifacts to {out_dir}"
    )
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Train RNIDS on CICIDS2017 (shared FlowAggregator features)")
    parser.add_argument("--flows-parquet", help="Combined labeled flows Parquet file (from Kaggle notebook)")
    parser.add_argument("--pcap", help="Single CICIDS2017 PCAP file (requires --labels-csv)")
    parser.add_argument("--labels-csv", help="Official TrafficLabelling CSV matching the PCAP")
    parser.add_argument("--time-tolerance-sec", type=float, default=120.0)
    parser.add_argument("--csv-time-offset-sec", type=float, default=0.0)
    parser.add_argument("--gap-seconds", type=float, default=60.0)
    parser.add_argument("--ae-epochs", type=int, default=20)
    parser.add_argument("--out-dir", default=os.path.join(BASE_DIR, "models_cicids2017"))
    parser.add_argument("--report-out", default=os.path.join(BASE_DIR, "reports", "metrics_cicids2017.json"))
    args = parser.parse_args()

    if args.flows_parquet:
        df = pd.read_parquet(args.flows_parquet)
        train_and_evaluate(
            df,
            out_dir=args.out_dir,
            report_path=args.report_out,
            gap_seconds=args.gap_seconds,
            ae_epochs=args.ae_epochs,
        )
    elif args.pcap and args.labels_csv:
        agg = FlowAggregator(idle_timeout=15.0, active_timeout=60.0, ignore_ports=set())
        flows = agg.extract_from_pcap(args.pcap)
        labels_df = pd.read_csv(args.labels_csv, encoding="latin1", low_memory=False)
        labeled, match_report = label_flows_from_csv(
            flows,
            labels_df,
            time_tolerance_sec=args.time_tolerance_sec,
            csv_time_offset_sec=args.csv_time_offset_sec,
        )
        print("[Label Match Report]", json.dumps(match_report, indent=2))
        df = pd.DataFrame(labeled)
        df["day"] = os.path.basename(args.pcap)
        train_and_evaluate(
            df,
            out_dir=args.out_dir,
            report_path=args.report_out,
            label_reports={os.path.basename(args.pcap): match_report},
            gap_seconds=args.gap_seconds,
            ae_epochs=args.ae_epochs,
        )
    else:
        parser.error("Provide --flows-parquet OR (--pcap and --labels-csv).")


if __name__ == "__main__":
    main()
