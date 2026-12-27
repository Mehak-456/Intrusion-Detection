"""
Model Training & Rigorous Evaluation Script for RNIDS.
Implements:
- Proper Train / Validation / Test split (threshold & model selection strictly on Validation; Test untouched).
- log1p transformation of skewed byte/duration features + One-Hot Encoding (fit strictly on Train).
- Rare-attack handling comparison (Random Forest baseline, class-weighted RF, RF + SMOTE on train only, XGBoost).
- Deep Autoencoder trained strictly on normal training samples, threshold chosen on validation set.
- Full evaluation of: Classifier alone, Autoencoder alone (binary anomaly), Hybrid Pipeline (classifier + AE).
- Leave-One-Attack-Family-Out (Zero-Day) evaluation on an attack family excluded from training.
- Verification check on simulated zero-day sample reconstruction error.
"""

import os
import sys
import json
import joblib
import numpy as np
from typing import Dict, Any, Tuple
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_recall_fscore_support,
    confusion_matrix,
    classification_report,
    roc_auc_score,
)
from sklearn.utils.class_weight import compute_sample_weight

# Ensure project root is importable
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

# Ensure SECRET_KEY exists when importing app settings in standalone training context
if not os.getenv("SECRET_KEY"):
    os.environ["SECRET_KEY"] = "training-ephemeral-key-not-used-for-auth"

from datasets.download_dataset import download_or_generate_dataset
from app.preprocessing.preprocessor import (
    DataPreprocessor,
    FLOW_OBSERVABLE_FEATURES,
    load_nsl_kdd_dataframe,
)
from app.ml.autoencoder import AutoencoderModel
from app.ml.pipeline import hybrid_decide
from app.packet_capture.simulator import simulator
from app.config.settings import settings

try:
    from imblearn.over_sampling import SMOTE
    HAS_SMOTE = True
except ImportError:
    HAS_SMOTE = False

try:
    from xgboost import XGBClassifier
    HAS_XGB = True
except ImportError:
    HAS_XGB = False


def evaluate_multiclass(y_true: np.ndarray, y_pred: np.ndarray, target_names: list) -> Dict[str, Any]:
    acc = accuracy_score(y_true, y_pred)
    pw, rw, f1w, _ = precision_recall_fscore_support(y_true, y_pred, average="weighted", zero_division=0)
    pm, rm, f1m, _ = precision_recall_fscore_support(y_true, y_pred, average="macro", zero_division=0)
    report = classification_report(y_true, y_pred, target_names=target_names, output_dict=True, zero_division=0)
    per_class = {
        cls: {
            "precision": round(float(report[cls]["precision"]), 4),
            "recall": round(float(report[cls]["recall"]), 4),
            "f1_score": round(float(report[cls]["f1-score"]), 4),
            "support": int(report[cls]["support"]),
        }
        for cls in target_names if cls in report
    }
    return {
        "accuracy": float(acc),
        "precision": float(pw),
        "recall": float(rw),
        "f1_score": float(f1w),
        "macro_precision": float(pm),
        "macro_recall": float(rm),
        "macro_f1": float(f1m),
        "confusion_matrix": confusion_matrix(y_true, y_pred).tolist(),
        "target_names": target_names,
        "per_class": per_class,
    }


def evaluate_binary_anomaly(y_is_attack: np.ndarray, scores: np.ndarray, threshold: float) -> Dict[str, Any]:
    preds = (scores > threshold).astype(int)
    acc = accuracy_score(y_is_attack, preds)
    p, r, f1, _ = precision_recall_fscore_support(y_is_attack, preds, average="binary", zero_division=0)
    tn, fp, fn, tp = confusion_matrix(y_is_attack, preds, labels=[0, 1]).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    try:
        auc = float(roc_auc_score(y_is_attack, scores))
    except ValueError:
        auc = 0.0
    return {
        "threshold": float(threshold),
        "accuracy": float(acc),
        "precision": float(p),
        "recall": float(r),
        "f1_score": float(f1),
        "false_positive_rate": round(fpr, 4),
        "roc_auc": round(auc, 4),
        "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp),
    }


def choose_ae_threshold_on_val(
    val_mse: np.ndarray, y_val_is_attack: np.ndarray, target_max_fpr: float = 0.05
) -> Tuple[float, Dict[str, Any]]:
    """Selects reconstruction MSE threshold strictly on the validation set.

    Searches candidate percentiles of normal validation MSE and picks the threshold
    maximizing binary F1 on validation while keeping normal FPR <= target_max_fpr
    (falls back to 95th percentile if no candidate satisfies constraints).
    """
    normal_mse = val_mse[y_val_is_attack == 0]
    best_threshold = float(np.percentile(normal_mse, 95))
    best_f1 = -1.0
    best_metrics = evaluate_binary_anomaly(y_val_is_attack, val_mse, best_threshold)

    for pct in [90, 92, 95, 97, 98, 99]:
        cand = float(np.percentile(normal_mse, pct))
        m = evaluate_binary_anomaly(y_val_is_attack, val_mse, cand)
        if m["false_positive_rate"] <= target_max_fpr and m["f1_score"] > best_f1:
            best_f1 = m["f1_score"]
            best_threshold = cand
            best_metrics = m
            best_metrics["selected_percentile"] = pct

    if "selected_percentile" not in best_metrics:
        best_metrics["selected_percentile"] = 95
    return best_threshold, best_metrics


def evaluate_hybrid_pipeline(
    clf: Any,
    ae: AutoencoderModel,
    X: np.ndarray,
    y_true: np.ndarray,
    target_names: list,
    normal_idx: int,
    confidence_threshold: float = 0.65,
) -> Dict[str, Any]:
    """Evaluates the combined Classifier + Autoencoder hybrid decision logic."""
    probs = clf.predict_proba(X)
    max_idx = np.argmax(probs, axis=1)
    max_conf = np.max(probs, axis=1)
    mse = ae.compute_mse(X)
    is_anom = mse > ae.threshold

    y_true_bin = (y_true != normal_idx).astype(int)
    y_pred_bin = np.zeros(len(y_true), dtype=int)
    zero_day_flags = 0
    zero_day_true_attacks = 0

    for i in range(len(y_true)):
        label = target_names[max_idx[i]]
        final_cls, is_threat, _ = hybrid_decide(
            label, float(max_conf[i]), bool(is_anom[i]), confidence_threshold=confidence_threshold
        )
        y_pred_bin[i] = 1 if is_threat else 0
        if final_cls == "Zero-Day Anomaly":
            zero_day_flags += 1
            if y_true_bin[i] == 1:
                zero_day_true_attacks += 1

    acc = accuracy_score(y_true_bin, y_pred_bin)
    p, r, f1, _ = precision_recall_fscore_support(y_true_bin, y_pred_bin, average="binary", zero_division=0)
    tn, fp, fn, tp = confusion_matrix(y_true_bin, y_pred_bin, labels=[0, 1]).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    return {
        "binary_accuracy": float(acc),
        "binary_precision": float(p),
        "binary_recall": float(r),
        "binary_f1_score": float(f1),
        "false_positive_rate": round(fpr, 4),
        "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp),
        "zero_day_flags_total": int(zero_day_flags),
        "zero_day_true_attacks": int(zero_day_true_attacks),
        "confidence_threshold": confidence_threshold,
    }


def run_leave_one_family_out(
    train_df, test_df, held_out_family: str = "u2r"
) -> Dict[str, Any]:
    """Trains a fresh pipeline with an entire attack family removed from training,
    and measures how well the Autoencoder & Hybrid system detect the unseen family."""
    print(f"\n[LOFO] Running Leave-One-Attack-Family-Out test (held out: '{held_out_family}')...")
    known_train = train_df[train_df["macro_label"] != held_out_family].copy()
    tr_df, val_df = train_test_split(
        known_train, test_size=0.2, random_state=42, stratify=known_train["macro_label"]
    )

    prep = DataPreprocessor(use_observable_only=True)
    X_tr, y_tr = prep.fit_transform_df(tr_df[FLOW_OBSERVABLE_FEATURES], tr_df["macro_label"])
    X_val = prep.transform_df(val_df[FLOW_OBSERVABLE_FEATURES])
    y_val = prep.target_encoder.transform(val_df["macro_label"])
    classes = list(prep.target_encoder.classes_)
    normal_idx = int(prep.target_encoder.transform(["normal"])[0])

    held_out_samples = test_df[test_df["macro_label"] == held_out_family].copy()
    if len(held_out_samples) == 0:
        return {"held_out_family": held_out_family, "sample_count": 0, "status": "no_test_samples"}
    X_unseen = prep.transform_df(held_out_samples[FLOW_OBSERVABLE_FEATURES])

    clf = RandomForestClassifier(
        n_estimators=150, max_depth=20, class_weight="balanced_subsample", random_state=42, n_jobs=-1
    )
    clf.fit(X_tr, y_tr)

    X_tr_norm = X_tr[y_tr == normal_idx]
    X_val_norm = X_val[y_val == normal_idx]
    ae = AutoencoderModel(input_dim=X_tr.shape[1])
    ae.train_on_normal(X_tr_norm, X_val_normal=X_val_norm, epochs=12, batch_size=256, save=False)

    val_mse = ae.compute_mse(X_val)
    y_val_bin = (y_val != normal_idx).astype(int)
    ae_thresh, _ = choose_ae_threshold_on_val(val_mse, y_val_bin, target_max_fpr=0.05)
    ae.threshold = ae_thresh

    unseen_mse = ae.compute_mse(X_unseen)
    ae_detected = int(np.sum(unseen_mse > ae.threshold))

    probs = clf.predict_proba(X_unseen)
    max_idx = np.argmax(probs, axis=1)
    max_conf = np.max(probs, axis=1)
    clf_missed_as_normal = int(np.sum(max_idx == normal_idx))

    hybrid_detected = 0
    hybrid_as_zero_day = 0
    for i in range(len(X_unseen)):
        label = classes[max_idx[i]]
        final_cls, is_threat, _ = hybrid_decide(label, float(max_conf[i]), bool(unseen_mse[i] > ae.threshold))
        if is_threat:
            hybrid_detected += 1
        if final_cls == "Zero-Day Anomaly":
            hybrid_as_zero_day += 1

    n = len(X_unseen)
    return {
        "held_out_family": held_out_family,
        "test_samples": int(n),
        "ae_threshold_val": round(float(ae_thresh), 6),
        "ae_mean_mse_unseen": round(float(np.mean(unseen_mse)), 6),
        "classifier_missed_as_normal": clf_missed_as_normal,
        "classifier_detection_rate": round(float((n - clf_missed_as_normal) / n), 4),
        "autoencoder_detected": ae_detected,
        "autoencoder_detection_rate": round(float(ae_detected / n), 4),
        "hybrid_detected": hybrid_detected,
        "hybrid_flagged_zero_day": hybrid_as_zero_day,
        "hybrid_detection_rate": round(float(hybrid_detected / n), 4),
    }


def run_training_pipeline():
    print("=========================================================")
    print(" Starting RNIDS Hybrid Machine Learning Training Pipeline ")
    print("=========================================================")

    # 1. Download or Generate Dataset
    train_file, test_file = download_or_generate_dataset()
    full_train_df = load_nsl_kdd_dataframe(train_file)
    test_df = load_nsl_kdd_dataframe(test_file)

    # 2. Split Train into Train (80%) / Validation (20%) — Test remains strictly untouched
    tr_df, val_df = train_test_split(
        full_train_df, test_size=0.2, random_state=42, stratify=full_train_df["macro_label"]
    )

    prep = DataPreprocessor(use_observable_only=True)
    X_train, y_train = prep.fit_transform_df(tr_df[FLOW_OBSERVABLE_FEATURES], tr_df["macro_label"])
    X_val = prep.transform_df(val_df[FLOW_OBSERVABLE_FEATURES])
    y_val = prep.target_encoder.transform(val_df["macro_label"])
    X_test = prep.transform_df(test_df[FLOW_OBSERVABLE_FEATURES])
    y_test = prep.target_encoder.transform(test_df["macro_label"])
    target_names = list(prep.target_encoder.classes_)
    normal_idx = int(prep.target_encoder.transform(["normal"])[0])
    prep.save_artifacts()

    print(
        f"[1/6] Preprocessing Complete ({prep.schema_name}: 28 live-observable flow features, "
        f"log1p + StandardScaler + OneHotEncoder fit on Train only).\n"
        f"      Train: {X_train.shape}, Val: {X_val.shape}, Test: {X_test.shape}, Classes: {target_names}"
    )

    # 3. Compare Candidate Classifiers (Rare-attack handling: class weights, SMOTE on train only, XGBoost)
    candidates: Dict[str, Any] = {}
    val_comparison: Dict[str, Any] = {}
    test_comparison: Dict[str, Any] = {}

    # (a) Random Forest Baseline
    print("[2/6] Training Random Forest (baseline)...")
    rf_base = RandomForestClassifier(n_estimators=150, max_depth=20, random_state=42, n_jobs=-1)
    rf_base.fit(X_train, y_train)
    candidates["rf_baseline"] = rf_base

    # (b) Random Forest with balanced_subsample class weights
    print("[2/6] Training Random Forest (class_weight='balanced_subsample')...")
    rf_weighted = RandomForestClassifier(
        n_estimators=200, max_depth=20, class_weight="balanced_subsample", random_state=42, n_jobs=-1
    )
    rf_weighted.fit(X_train, y_train)
    candidates["rf_class_weight"] = rf_weighted

    # (c) Random Forest + SMOTE (applied strictly on training split only!)
    if HAS_SMOTE:
        print("[2/6] Applying SMOTE on training split only & training Random Forest...")
        min_class_count = int(np.min(np.bincount(y_train)))
        k_neighbors = max(1, min(5, min_class_count - 1))
        # Target moderate oversampling for rare classes to avoid exploding runtime/memory
        counts = np.bincount(y_train)
        median_target = int(np.median(counts))
        sampling_strategy = {
            cls: max(int(counts[cls]), min(median_target, 5000))
            for cls in range(len(counts))
        }
        smote = SMOTE(random_state=42, k_neighbors=k_neighbors, sampling_strategy=sampling_strategy)
        X_train_smote, y_train_smote = smote.fit_resample(X_train, y_train)
        rf_smote = RandomForestClassifier(n_estimators=200, max_depth=20, random_state=42, n_jobs=-1)
        rf_smote.fit(X_train_smote, y_train_smote)
        candidates["rf_smote"] = rf_smote
        print(f"      SMOTE resampled train shape: {X_train_smote.shape}")
    else:
        print("[2/6] imbalanced-learn not installed; skipping SMOTE.")

    # (d) XGBoost with balanced sample weights (if installed)
    if HAS_XGB:
        print("[2/6] Training XGBoost (balanced sample weights)...")
        sample_weights = compute_sample_weight(class_weight="balanced", y=y_train)
        xgb = XGBClassifier(
            n_estimators=200,
            max_depth=6,
            learning_rate=0.1,
            subsample=0.8,
            colsample_bytree=0.8,
            eval_metric="mlogloss",
            random_state=42,
            n_jobs=-1,
        )
        xgb.fit(X_train, y_train, sample_weight=sample_weights)
        candidates["xgboost_weighted"] = xgb
    else:
        print("[2/6] xgboost not installed; skipping XGBoost.")

    # Score all candidates on Validation & Test
    best_name = None
    best_val_macro_f1 = -1.0
    for name, clf in candidates.items():
        val_m = evaluate_multiclass(y_val, clf.predict(X_val), target_names)
        test_m = evaluate_multiclass(y_test, clf.predict(X_test), target_names)
        val_comparison[name] = {
            "accuracy": round(val_m["accuracy"], 4),
            "weighted_f1": round(val_m["f1_score"], 4),
            "macro_f1": round(val_m["macro_f1"], 4),
            "r2l_recall": val_m["per_class"].get("r2l", {}).get("recall", 0.0),
            "u2r_recall": val_m["per_class"].get("u2r", {}).get("recall", 0.0),
        }
        test_comparison[name] = {
            "accuracy": round(test_m["accuracy"], 4),
            "weighted_f1": round(test_m["f1_score"], 4),
            "macro_f1": round(test_m["macro_f1"], 4),
            "r2l_recall": test_m["per_class"].get("r2l", {}).get("recall", 0.0),
            "u2r_recall": test_m["per_class"].get("u2r", {}).get("recall", 0.0),
            "per_class": test_m["per_class"],
            "confusion_matrix": test_m["confusion_matrix"],
        }
        print(
            f"      {name:18s} | Val Macro-F1={val_m['macro_f1']:.4f} | "
            f"Test Acc={test_m['accuracy']*100:.2f}% | Test W-F1={test_m['f1_score']:.4f} | "
            f"Test M-F1={test_m['macro_f1']:.4f} | "
            f"R2L rec={test_comparison[name]['r2l_recall']:.4f} | "
            f"U2R rec={test_comparison[name]['u2r_recall']:.4f}"
        )
        # Select best model on VALIDATION set (macro F1 rewards rare attack recall)
        if val_m["macro_f1"] > best_val_macro_f1:
            best_val_macro_f1 = val_m["macro_f1"]
            best_name = name

    best_clf = candidates[best_name]
    print(f"[3/6] Selected best classifier on Validation Macro-F1: {best_name} ({best_val_macro_f1:.4f})")

    # Calibrate rare-class probability thresholds ('r2l', 'u2r') strictly on VALIDATION set
    val_probs = best_clf.predict_proba(X_val)
    class_thresholds: Dict[str, float] = {}
    for rare_cls in ("r2l", "u2r"):
        if rare_cls not in target_names:
            continue
        cidx = target_names.index(rare_cls)
        y_bin = (y_val == cidx).astype(int)
        p_cls = val_probs[:, cidx]
        best_t, best_f1 = 0.5, -1.0
        for cand in [0.02, 0.03, 0.05, 0.08, 0.10, 0.15, 0.20, 0.25, 0.30, 0.40, 0.50]:
            _, _, f1_c, _ = precision_recall_fscore_support(
                y_bin, (p_cls >= cand).astype(int), average="binary", zero_division=0
            )
            if f1_c > best_f1:
                best_f1 = f1_c
                best_t = cand
        val_norm_p = val_probs[y_val == normal_idx, cidx]
        low_fpr_t = best_t
        for cand in [0.02, 0.03, 0.05, 0.08, 0.10, 0.15, 0.20, 0.25, 0.30, 0.40, 0.50]:
            if float(np.mean(val_norm_p >= cand)) <= 0.002:
                low_fpr_t = cand
                break
        class_thresholds[rare_cls] = float(min(best_t, low_fpr_t))
    print(f"[3/6] Validation-calibrated rare-class thresholds (val normal FPR <= 0.2%): {class_thresholds}")

    # Save best classifier + thresholds + random_forest.pkl + xgboost.pkl
    os.makedirs(settings.MODEL_DIR, exist_ok=True)
    joblib.dump({"name": best_name, "model": best_clf, "class_thresholds": class_thresholds}, settings.BEST_MODEL_PATH)
    joblib.dump(candidates["rf_class_weight"], settings.RF_MODEL_PATH)
    if "xgboost_weighted" in candidates:
        joblib.dump(candidates["xgboost_weighted"], settings.XGB_MODEL_PATH)

    # Full test report of selected classifier
    best_test_metrics = evaluate_multiclass(y_test, best_clf.predict(X_test), target_names)
    rf_importances = getattr(best_clf, "feature_importances_", None)
    top_features = []
    if rf_importances is not None:
        pairs = [
            {"feature": prep.feature_names[i], "importance": round(float(imp), 4)}
            for i, imp in enumerate(rf_importances) if i < len(prep.feature_names)
        ]
        top_features = sorted(pairs, key=lambda x: x["importance"], reverse=True)[:10]

    # 4. Train Autoencoder strictly on normal training samples & tune threshold on Validation set
    X_train_normal = X_train[y_train == normal_idx]
    X_val_normal = X_val[y_val == normal_idx]
    print(f"[4/6] Training Deep Autoencoder on {len(X_train_normal)} normal train samples...")
    ae_model = AutoencoderModel(input_dim=X_train.shape[1])
    ae_train_info = ae_model.train_on_normal(
        X_train_normal,
        X_val_normal=X_val_normal,
        epochs=15,
        batch_size=128,
        save=False,
    )

    val_mse = ae_model.compute_mse(X_val)
    y_val_bin = (y_val != normal_idx).astype(int)
    chosen_threshold, ae_val_metrics = choose_ae_threshold_on_val(val_mse, y_val_bin, target_max_fpr=0.05)
    ae_model.threshold = chosen_threshold
    ae_model.save_model()

    test_mse = ae_model.compute_mse(X_test)
    y_test_bin = (y_test != normal_idx).astype(int)
    ae_test_metrics = evaluate_binary_anomaly(y_test_bin, test_mse, chosen_threshold)
    print(
        f"[4/6] Autoencoder threshold (from Val, FPR<=5%): {chosen_threshold:.6f} | "
        f"Test Recall={ae_test_metrics['recall']:.4f}, FPR={ae_test_metrics['false_positive_rate']:.4f}, "
        f"AUC={ae_test_metrics['roc_auc']:.4f}"
    )

    # 5. Evaluate Hybrid Pipeline (Selected Classifier + Autoencoder) on untouched Test set
    hybrid_test_metrics = evaluate_hybrid_pipeline(
        best_clf, ae_model, X_test, y_test, target_names, normal_idx, confidence_threshold=0.65
    )
    print(
        f"[5/6] Hybrid Test Binary Metrics | Acc={hybrid_test_metrics['binary_accuracy']*100:.2f}%, "
        f"P={hybrid_test_metrics['binary_precision']:.4f}, R={hybrid_test_metrics['binary_recall']:.4f}, "
        f"F1={hybrid_test_metrics['binary_f1_score']:.4f}, FPR={hybrid_test_metrics['false_positive_rate']:.4f}"
    )

    # Check simulated zero-day packet MSE against threshold
    sim_zd = simulator.generate_single_packet("zero_day")
    sim_zd_vec = prep.transform_single_packet(sim_zd)
    sim_zd_mse, sim_zd_anom = ae_model.predict_reconstruction_error(sim_zd_vec)
    sim_zd_check = {
        "autoencoder_mse": round(float(sim_zd_mse), 6),
        "threshold": round(float(ae_model.threshold), 6),
        "detected_as_anomaly": bool(sim_zd_anom),
    }
    print(f"      Simulated zero-day check: MSE={sim_zd_mse:.6f} vs threshold={ae_model.threshold:.6f} -> anomaly={sim_zd_anom}")

    # 6. Leave-One-Attack-Family-Out Zero-Day Evaluation
    lofo_probe = run_leave_one_family_out(full_train_df, test_df, held_out_family="probe")
    lofo_u2r = run_leave_one_family_out(full_train_df, test_df, held_out_family="u2r")
    print(
        f"[6/6] LOFO Probe (held out): AE caught {lofo_probe.get('autoencoder_detection_rate', 0)*100:.1f}%, "
        f"Hybrid caught {lofo_probe.get('hybrid_detection_rate', 0)*100:.1f}%"
    )
    print(
        f"[6/6] LOFO U2R (held out):   AE caught {lofo_u2r.get('autoencoder_detection_rate', 0)*100:.1f}%, "
        f"Hybrid caught {lofo_u2r.get('hybrid_detection_rate', 0)*100:.1f}%"
    )

    report = {
        "dataset": "NSL-KDD (KDDTrain+ / KDDTest+)",
        "feature_schema": prep.schema_name,
        "excluded_unobservable_content_features": 13,
        "preprocessing": "28 live-observable flow features + log1p(duration, src_bytes, dst_bytes) + StandardScaler + OneHotEncoder (fit on train split only)",
        "total_train_samples": int(len(X_train)),
        "total_val_samples": int(len(X_val)),
        "total_test_samples": int(len(X_test)),
        "num_encoded_features": int(X_train.shape[1]),
        "selected_classifier": best_name,
        "rare_class_thresholds": class_thresholds,
        "classifier": {
            "model_name": best_name,
            "accuracy": best_test_metrics["accuracy"],
            "precision": best_test_metrics["precision"],
            "recall": best_test_metrics["recall"],
            "f1_score": best_test_metrics["f1_score"],
            "macro_precision": best_test_metrics["macro_precision"],
            "macro_recall": best_test_metrics["macro_recall"],
            "macro_f1": best_test_metrics["macro_f1"],
            "confusion_matrix": best_test_metrics["confusion_matrix"],
            "target_names": target_names,
            "per_class": best_test_metrics["per_class"],
            "top_features": top_features,
        },
        "model_comparison_validation": val_comparison,
        "model_comparison_test": test_comparison,
        "autoencoder": {
            "threshold": float(chosen_threshold),
            "threshold_source": "validation_set",
            "selected_percentile": ae_val_metrics.get("selected_percentile", 95),
            "mean_mse": ae_train_info["mean_mse"],
            "max_mse": ae_train_info["max_mse"],
            "min_mse": ae_train_info["min_mse"],
            "input_dim": int(X_train.shape[1]),
            "use_tensorflow": ae_train_info["use_tensorflow"],
            "validation_metrics": ae_val_metrics,
            "test_metrics": ae_test_metrics,
            "simulated_zero_day_check": sim_zd_check,
        },
        "hybrid_test_metrics": hybrid_test_metrics,
        "leave_one_family_out": [lofo_probe, lofo_u2r],
    }

    report_path = os.path.join(settings.REPORT_DIR, "metrics_summary.json")
    os.makedirs(settings.REPORT_DIR, exist_ok=True)
    with open(report_path, "w") as f:
        json.dump(report, f, indent=2)

    print("=========================================================")
    print(f" Training Complete! Report saved to {report_path}")
    print(f" Model artifacts saved to {settings.MODEL_DIR}")
    print("=========================================================")


if __name__ == "__main__":
    run_training_pipeline()
