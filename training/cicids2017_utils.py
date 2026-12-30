"""
Reusable CICIDS2017 & CTU-IDSEVAL-6 helpers shared by:
- training/train_cicids2017.py
- training/cicids2017_kaggle_pipeline.ipynb
- tests/test_cicids2017_integration.py

Design guarantees:
- Exact approved 9-class attack mapping (BENIGN -> "normal").
- Flow labeling matches IP + port + protocol + time (forward & reverse 5-tuple).
- NEVER silently labels unmatched or conflicting flows as "normal".
- Chronological time-block train/val/test split with a gap buffer (no random shuffling).
- Per-class precision, recall, F1, and false positive rate (FPR) reporting.
"""

import os
import re
from collections import Counter, defaultdict
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, confusion_matrix, precision_recall_fscore_support

REQUIRED_MODEL_ARTIFACTS: Tuple[str, ...] = (
    "best_classifier.pkl",
    "scaler.pkl",
    "label_encoder.pkl",
    "feature_names.pkl",
    "autoencoder.keras",
    "autoencoder_threshold.pkl",
)

# Approved 9-class mapping for CICIDS2017 official 15 labels
CICIDS2017_CLASSES: List[str] = [
    "normal",
    "dos",
    "ddos",
    "portscan",
    "bruteforce",
    "webattack",
    "botnet",
    "infiltration",
    "heartbleed",
]

# Normalized keys (lowercase, dashes unified, repeated spaces collapsed)
_NORMALIZED_LABEL_MAP: Dict[str, str] = {
    "benign": "normal",
    "dos goldeneye": "dos",
    "dos hulk": "dos",
    "dos slowhttptest": "dos",
    "dos slowloris": "dos",
    "ddos": "ddos",
    "portscan": "portscan",
    "port scan": "portscan",
    "ftp patator": "bruteforce",
    "ssh patator": "bruteforce",
    "web attack brute force": "webattack",
    "web attack xss": "webattack",
    "web attack sql injection": "webattack",
    "bot": "botnet",
    "botnet": "botnet",
    "infiltration": "infiltration",
    "heartbleed": "heartbleed",
}

PROTO_NUM_TO_NAME: Dict[str, str] = {
    "6": "tcp",
    "17": "udp",
    "1": "icmp",
    "tcp": "tcp",
    "udp": "udp",
    "icmp": "icmp",
}


def normalize_raw_label(raw_label: Any) -> str:
    """Normalizes encoding quirks (e.g. 'Web Attack  Brute Force', en-dash, extra spaces)."""
    text = str(raw_label or "").strip().lower()
    text = text.replace("\ufffd", " ").replace("\u2013", " ").replace("\u2014", " ").replace("-", " ")
    text = re.sub(r"[^a-z0-9]+", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def map_cicids2017_label(raw_label: Any) -> Optional[str]:
    """Maps an official CICIDS2017 label to the approved 9-class scheme.

    Returns None for unknown/unrecognized labels so callers never silently map them to 'normal'.
    """
    norm = normalize_raw_label(raw_label)
    if norm in _NORMALIZED_LABEL_MAP:
        return _NORMALIZED_LABEL_MAP[norm]
    # Handle truncated/mojibake Web Attack labels (e.g. 'web attack bruteforce' / 'web attack sqli')
    if norm.startswith("web attack"):
        if "brute" in norm:
            return "webattack"
        if "xss" in norm:
            return "webattack"
        if "sql" in norm:
            return "webattack"
    return None


def normalize_protocol(proto: Any) -> str:
    s = str(proto or "").strip().lower()
    if s.endswith(".0"):
        s = s[:-2]
    return PROTO_NUM_TO_NAME.get(s, s or "other")


def normalize_cicids_columns(df: pd.DataFrame) -> pd.DataFrame:
    """Strips whitespace and returns a copy with lowercased canonical column names."""
    out = df.copy()
    out.columns = [re.sub(r"\s+", " ", str(c).strip().lower()) for c in out.columns]
    return out


def parse_cicids_timestamp(series: pd.Series, offset_seconds: float = 0.0) -> pd.Series:
    """Parses CICIDS2017 Timestamp strings to Unix epoch seconds (float64).

    CICIDS2017 TrafficLabelling CSVs use day-first format like '7/7/2017 3:30' or
    '03/07/2017 08:55:58' (local Atlantic Daylight Time, ADT = UTC-3). Pass
    `offset_seconds` (e.g. +10800 to shift ADT naive timestamps to UTC epoch) to align
    with PCAP packet timestamps.
    """
    dt = pd.to_datetime(series, dayfirst=True, errors="coerce")
    epochs = (dt.astype("int64") / 1e9) + float(offset_seconds)
    epochs = epochs.where(dt.notna(), np.nan)
    return epochs.astype(np.float64)


def _canonical_tuple(src_ip: str, src_port: int, dst_ip: str, dst_port: int, proto: str) -> Tuple:
    fwd = (src_ip, src_port, dst_ip, dst_port, proto)
    rev = (dst_ip, dst_port, src_ip, src_port, proto)
    return fwd if fwd <= rev else rev


def label_flows_from_csv(
    flows: Sequence[Dict[str, Any]],
    labels_df: pd.DataFrame,
    time_tolerance_sec: float = 120.0,
    csv_time_offset_sec: float = 0.0,
    label_mapper: Callable[[Any], Optional[str]] = map_cicids2017_label,
    detail_col_candidates: Tuple[str, ...] = ("detailed-label", "detailed_label", "detailed label"),
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Matches FlowAggregator flow dicts against labeled CSV rows using IP + port + protocol + time.

    Expected CSV columns (case/whitespace-insensitive):
      - source ip / src_ip
      - destination ip / dst_ip
      - source port / src_port
      - destination port / dst_port
      - protocol
      - timestamp / ts
      - label

    Unmatched flows, unknown labels, and multi-label time-window conflicts are EXCLUDED
    from the returned labeled list — NEVER silently labeled as 'normal'.
    """
    df = normalize_cicids_columns(labels_df)

    def _pick(*candidates: str) -> str:
        for c in candidates:
            if c in df.columns:
                return c
        raise ValueError(f"Missing required column (tried {candidates}). Found: {list(df.columns)[:20]}")

    c_src_ip = _pick("source ip", "src ip", "src_ip", "id.orig_h")
    c_dst_ip = _pick("destination ip", "dst ip", "dst_ip", "id.resp_h")
    c_src_pt = _pick("source port", "src port", "src_port", "id.orig_p")
    c_dst_pt = _pick("destination port", "dst port", "dst_port", "id.resp_p")
    c_proto = _pick("protocol", "proto")
    c_time = _pick("timestamp", "start_time", "ts")
    c_label = _pick("label")

    # Parse timestamps (numeric epoch seconds supported directly; otherwise CICIDS dayfirst format)
    raw_ts = df[c_time]
    if pd.api.types.is_numeric_dtype(raw_ts):
        ts_epochs = raw_ts.astype(np.float64) + float(csv_time_offset_sec)
    else:
        ts_epochs = parse_cicids_timestamp(raw_ts, offset_seconds=csv_time_offset_sec)

    src_ips = df[c_src_ip].astype(str).str.strip().tolist()
    dst_ips = df[c_dst_ip].astype(str).str.strip().tolist()
    src_pts = pd.to_numeric(df[c_src_pt], errors="coerce").fillna(-1).astype(int).tolist()
    dst_pts = pd.to_numeric(df[c_dst_pt], errors="coerce").fillna(-1).astype(int).tolist()
    protos = [normalize_protocol(p) for p in df[c_proto].tolist()]
    raw_labels = df[c_label].tolist()
    ts_list = ts_epochs.tolist()
    c_detail = next((c for c in detail_col_candidates if c in df.columns), None)
    detail_vals = df[c_detail].astype(str).str.strip().tolist() if c_detail else [None] * len(df)

    index: Dict[Tuple, List[Tuple[float, str, str, Optional[str]]]] = defaultdict(list)
    csv_unknown_labels: Counter = Counter()
    csv_bad_rows = 0

    for sip, dip, sp, dp, proto, ts, rlab, dlab in zip(
        src_ips, dst_ips, src_pts, dst_pts, protos, ts_list, raw_labels, detail_vals
    ):
        if sp < 0 or dp < 0 or not np.isfinite(ts):
            csv_bad_rows += 1
            continue
        mapped = label_mapper(rlab)
        if mapped is None:
            csv_unknown_labels[str(rlab).strip()] += 1
            continue
        key = _canonical_tuple(sip, sp, dip, dp, proto)
        index[key].append((float(ts), mapped, str(rlab).strip(), dlab))

    labeled: List[Dict[str, Any]] = []
    stats = Counter()
    class_counts: Counter = Counter()
    raw_label_counts: Counter = Counter()
    unmatched_protos: Counter = Counter()
    flows_missing_ts = 0

    for flow in flows:
        if "start_time" not in flow or flow["start_time"] is None:
            flows_missing_ts += 1
            stats["missing_flow_timestamp"] += 1
            continue

        sip = str(flow.get("src_ip", "")).strip()
        dip = str(flow.get("dst_ip", "")).strip()
        sp = int(flow.get("src_port", 0))
        dp = int(flow.get("dst_port", 0))
        proto = normalize_protocol(flow.get("protocol_type", flow.get("protocol", "")))
        f_start = float(flow["start_time"])
        f_end = float(flow.get("last_seen", f_start))

        key = _canonical_tuple(sip, sp, dip, dp, proto)
        candidates = index.get(key)
        if not candidates:
            stats["unmatched"] += 1
            unmatched_protos[proto] += 1
            continue

        in_window = [
            (ts, mapped, rlab, dlab)
            for (ts, mapped, rlab, dlab) in candidates
            if (f_start - time_tolerance_sec) <= ts <= (f_end + time_tolerance_sec)
        ]
        if not in_window:
            stats["unmatched_time_window"] += 1
            unmatched_protos[proto] += 1
            continue

        distinct_labels = {m for _, m, _, _ in in_window}
        if len(distinct_labels) > 1:
            stats["ambiguous_conflict"] += 1
            continue

        # Pick nearest timestamp match within window
        best_ts, best_mapped, best_raw, best_detail = min(in_window, key=lambda x: abs(x[0] - f_start))
        enriched = dict(flow)
        enriched["label"] = best_mapped
        enriched["raw_label"] = best_raw
        if best_detail and best_detail.lower() not in ("", "-", "nan", "none"):
            enriched["detailed_label"] = best_detail
        enriched["label_time_delta_sec"] = round(abs(best_ts - f_start), 3)
        labeled.append(enriched)

        if len(in_window) == 1:
            stats["matched_unique"] += 1
        else:
            stats["matched_same_label_multi"] += 1
        class_counts[best_mapped] += 1
        raw_label_counts[best_raw] += 1

    total = len(flows)
    matched_total = len(labeled)
    unmatched_total = stats["unmatched"] + stats["unmatched_time_window"] + stats["missing_flow_timestamp"]

    report = {
        "total_extracted_flows": total,
        "matched_flows": matched_total,
        "match_rate": round(matched_total / total, 6) if total else 0.0,
        "matched_unique": int(stats["matched_unique"]),
        "matched_same_label_multi": int(stats["matched_same_label_multi"]),
        "ambiguous_conflict_excluded": int(stats["ambiguous_conflict"]),
        "unmatched_excluded": int(unmatched_total),
        "unmatched_no_5tuple": int(stats["unmatched"]),
        "unmatched_outside_time_window": int(stats["unmatched_time_window"]),
        "flows_missing_timestamp": int(flows_missing_ts),
        "time_tolerance_sec": float(time_tolerance_sec),
        "csv_time_offset_sec": float(csv_time_offset_sec),
        "csv_bad_rows_skipped": int(csv_bad_rows),
        "csv_unknown_labels_excluded": dict(csv_unknown_labels),
        "unmatched_by_protocol": dict(unmatched_protos),
        "matched_class_counts": dict(class_counts),
        "matched_raw_label_counts": dict(raw_label_counts),
    }
    return labeled, report


def time_block_split(
    df: pd.DataFrame,
    time_col: str = "start_time",
    group_col: Optional[str] = "day",
    train_frac: float = 0.60,
    val_frac: float = 0.20,
    gap_seconds: float = 60.0,
) -> Tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, Dict[str, Any]]:
    """Chronological time-block split (with optional gap buffer) within each day/capture group.

    Prevents leakage from ongoing connections or adjacent attack bursts appearing in both
    train and test splits. Never randomly shuffles rows across time.
    """
    if not (0.0 < train_frac < 1.0 and 0.0 < val_frac < 1.0 and (train_frac + val_frac) < 1.0):
        raise ValueError("train_frac and val_frac must be positive and sum to < 1.0.")

    train_parts, val_parts, test_parts = [], [], []
    block_summaries: List[Dict[str, Any]] = []
    gap_dropped_total = 0

    groups = df.groupby(group_col, sort=True) if (group_col and group_col in df.columns) else [("all", df)]
    for gname, part in groups:
        ordered = part.sort_values(time_col, kind="mergesort")
        n = len(ordered)
        if n == 0:
            continue
        t_vals = ordered[time_col].to_numpy(dtype=np.float64)
        t_min, t_max = float(t_vals[0]), float(t_vals[-1])
        span = t_max - t_min

        if span <= 0:
            # Degenerate identical timestamps: split sequentially by index
            i1 = int(n * train_frac)
            i2 = int(n * (train_frac + val_frac))
            tr, va, te = ordered.iloc[:i1], ordered.iloc[i1:i2], ordered.iloc[i2:]
            gap_dropped = 0
        else:
            cut1 = t_min + span * train_frac
            cut2 = t_min + span * (train_frac + val_frac)
            tr = ordered[ordered[time_col] <= (cut1 - gap_seconds / 2.0)]
            va = ordered[
                (ordered[time_col] > (cut1 + gap_seconds / 2.0))
                & (ordered[time_col] <= (cut2 - gap_seconds / 2.0))
            ]
            te = ordered[ordered[time_col] > (cut2 + gap_seconds / 2.0)]
            gap_dropped = n - (len(tr) + len(va) + len(te))

        gap_dropped_total += gap_dropped
        train_parts.append(tr)
        val_parts.append(va)
        test_parts.append(te)
        block_summaries.append({
            "group": str(gname),
            "total": int(n),
            "train": int(len(tr)),
            "val": int(len(va)),
            "test": int(len(te)),
            "gap_dropped": int(gap_dropped),
        })

    train_df = pd.concat(train_parts, ignore_index=True) if train_parts else df.iloc[0:0].copy()
    val_df = pd.concat(val_parts, ignore_index=True) if val_parts else df.iloc[0:0].copy()
    test_df = pd.concat(test_parts, ignore_index=True) if test_parts else df.iloc[0:0].copy()

    def _counts(sub: pd.DataFrame) -> Dict[str, int]:
        if "label" not in sub.columns or sub.empty:
            return {}
        return {str(k): int(v) for k, v in sub["label"].value_counts().items()}

    all_classes = sorted(set(_counts(train_df)) | set(_counts(val_df)) | set(_counts(test_df)))
    missing_report = {
        split_name: [c for c in all_classes if c not in _counts(sub)]
        for split_name, sub in (("train", train_df), ("val", val_df), ("test", test_df))
    }

    summary = {
        "strategy": "chronological_time_block_with_gap",
        "train_frac": train_frac,
        "val_frac": val_frac,
        "test_frac": round(1.0 - train_frac - val_frac, 4),
        "gap_seconds": gap_seconds,
        "gap_dropped_total": int(gap_dropped_total),
        "class_counts": {
            "train": _counts(train_df),
            "val": _counts(val_df),
            "test": _counts(test_df),
        },
        "classes_missing_from_split": missing_report,
        "blocks": block_summaries,
    }
    return train_df, val_df, test_df, summary


def compute_multiclass_metrics(
    y_true: Sequence[int],
    y_pred: Sequence[int],
    target_names: Sequence[str],
    model_name: str = "classifier",
) -> Dict[str, Any]:
    """Computes overall + per-class precision, recall, F1, false positive rate (FPR), and confusion matrix."""
    y_true_arr = np.asarray(y_true)
    y_pred_arr = np.asarray(y_pred)
    labels = list(range(len(target_names)))

    acc = accuracy_score(y_true_arr, y_pred_arr)
    pw, rw, f1w, _ = precision_recall_fscore_support(
        y_true_arr, y_pred_arr, labels=labels, average="weighted", zero_division=0
    )
    pm, rm, f1m, _ = precision_recall_fscore_support(
        y_true_arr, y_pred_arr, labels=labels, average="macro", zero_division=0
    )
    p_cls, r_cls, f1_cls, sup_cls = precision_recall_fscore_support(
        y_true_arr, y_pred_arr, labels=labels, average=None, zero_division=0
    )
    cm = confusion_matrix(y_true_arr, y_pred_arr, labels=labels)
    total = int(cm.sum())

    per_class: Dict[str, Dict[str, Any]] = {}
    for i, name in enumerate(target_names):
        tp = int(cm[i, i])
        fp = int(cm[:, i].sum() - tp)
        fn = int(cm[i, :].sum() - tp)
        tn = int(total - tp - fp - fn)
        fpr = (fp / (fp + tn)) if (fp + tn) > 0 else 0.0
        per_class[str(name)] = {
            "precision": round(float(p_cls[i]), 4),
            "recall": round(float(r_cls[i]), 4),
            "f1_score": round(float(f1_cls[i]), 4),
            "false_positive_rate": round(float(fpr), 4),
            "support": int(sup_cls[i]),
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "tn": tn,
        }

    return {
        "model_name": model_name,
        "accuracy": float(acc),
        "precision": float(pw),
        "recall": float(rw),
        "f1_score": float(f1w),
        "macro_precision": float(pm),
        "macro_recall": float(rm),
        "macro_f1": float(f1m),
        "target_names": [str(n) for n in target_names],
        "confusion_matrix": cm.tolist(),
        "per_class": per_class,
    }


def compute_binary_metrics(y_true_threat: Sequence[int], y_pred_threat: Sequence[int]) -> Dict[str, Any]:
    """Computes binary (normal=0, threat=1) accuracy, precision, recall, F1, and FPR."""
    yt = np.asarray(y_true_threat, dtype=int)
    yp = np.asarray(y_pred_threat, dtype=int)
    cm = confusion_matrix(yt, yp, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
    prec, rec, f1, _ = precision_recall_fscore_support(yt, yp, average="binary", zero_division=0)
    fpr = (fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    return {
        "binary_accuracy": float(accuracy_score(yt, yp)),
        "binary_precision": float(prec),
        "binary_recall": float(rec),
        "binary_f1_score": float(f1),
        "false_positive_rate": round(float(fpr), 4),
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "tp": tp,
    }


def map_ctu_high_level_label(raw_label: Any) -> Optional[str]:
    """Maps CTU-IDSEVAL-6 high-level labels strictly:
      Benign -> 'normal'
      Malicious -> 'malicious'
      Background / empty / unknown -> None (excluded, never silently treated as benign)
    """
    norm = normalize_raw_label(raw_label)
    if norm == "benign":
        return "normal"
    if norm in ("malicious", "malware", "attack"):
        return "malicious"
    return None


def summarize_ctu_idseval6_results(
    labeled_flows: Sequence[Dict[str, Any]],
    predictions: Sequence[Dict[str, Any]],
    unrecognized_threshold: float = 0.50,
) -> Dict[str, Any]:
    """Evaluates CICIDS2017-trained hybrid predictions on CTU-IDSEVAL-6 WITHOUT tuning.

    Groups results by `detailed_label` (or `raw_label`) and explicitly lists malicious
    behaviors whose detection rate falls below `unrecognized_threshold`.
    """
    if len(labeled_flows) != len(predictions):
        raise ValueError("labeled_flows and predictions must have the same length.")

    y_true_bin, y_pred_bin, y_pred_ae = [], [], []
    by_behavior: Dict[str, Counter] = defaultdict(Counter)
    behavior_high_level: Dict[str, str] = {}
    behavior_verdicts: Dict[str, Counter] = defaultdict(Counter)

    for flow, pred in zip(labeled_flows, predictions):
        high = str(flow.get("label", "")).lower()
        if high not in ("normal", "malicious"):
            continue
        beh = str(flow.get("detailed_label") or flow.get("raw_label") or high).strip()
        is_threat_true = 1 if high == "malicious" else 0
        is_threat_pred = 1 if pred.get("is_threat") else 0
        ae_anom = 1 if (float(pred.get("autoencoder_mse", 0.0)) > float(pred.get("autoencoder_threshold", 0.0))) else 0

        y_true_bin.append(is_threat_true)
        y_pred_bin.append(is_threat_pred)
        y_pred_ae.append(ae_anom)

        behavior_high_level[beh] = high
        by_behavior[beh]["total"] += 1
        by_behavior[beh]["hybrid_flagged"] += is_threat_pred
        by_behavior[beh]["ae_flagged"] += ae_anom
        by_behavior[beh]["clf_flagged"] += (1 if str(pred.get("rf_prediction", "normal")).lower() != "normal" else 0)
        by_behavior[beh]["zero_day_flagged"] += (1 if pred.get("is_zero_day") else 0)
        behavior_verdicts[beh][str(pred.get("final_classification", "unknown"))] += 1

    per_behavior: List[Dict[str, Any]] = []
    unrecognized: List[Dict[str, Any]] = []

    for beh in sorted(by_behavior):
        c = by_behavior[beh]
        n = c["total"]
        high = behavior_high_level[beh]
        hyb_rate = c["hybrid_flagged"] / n if n else 0.0
        entry = {
            "behavior": beh,
            "high_level_label": high,
            "count": int(n),
            "hybrid_flagged": int(c["hybrid_flagged"]),
            "hybrid_flag_rate": round(float(hyb_rate), 4),
            "classifier_flag_rate": round(float(c["clf_flagged"] / n), 4) if n else 0.0,
            "autoencoder_flag_rate": round(float(c["ae_flagged"] / n), 4) if n else 0.0,
            "zero_day_flagged": int(c["zero_day_flagged"]),
            "top_verdicts": dict(behavior_verdicts[beh].most_common(5)),
        }
        per_behavior.append(entry)
        if high == "malicious" and hyb_rate < unrecognized_threshold:
            unrecognized.append({
                "behavior": beh,
                "count": int(n),
                "hybrid_detection_rate": round(float(hyb_rate), 4),
                "reason": "Below detection threshold without CTU-specific training/tuning",
            })

    overall = compute_binary_metrics(y_true_bin, y_pred_bin) if y_true_bin else {}
    ae_only = compute_binary_metrics(y_true_bin, y_pred_ae) if y_true_bin else {}
    return {
        "dataset": "CTU-IDSEVAL-6 (Zenodo 21027042)",
        "evaluated_flows": len(y_true_bin),
        "tuned_on_ctu": False,
        "unrecognized_threshold": unrecognized_threshold,
        "hybrid_binary_metrics": overall,
        "autoencoder_only_metrics": ae_only,
        "per_behavior": per_behavior,
        "unrecognized_behaviors": unrecognized,
    }


def validate_model_dir(model_dir: str) -> Tuple[bool, List[str]]:
    """Checks whether all 6 required model artifacts exist in model_dir."""
    missing = [f for f in REQUIRED_MODEL_ARTIFACTS if not os.path.isfile(os.path.join(model_dir, f))]
    return (len(missing) == 0), missing
