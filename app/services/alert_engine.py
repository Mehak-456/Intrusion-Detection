"""
Alert Generation & Deduplication Engine for RNIDS.
Evaluates prediction results and persists Security Alerts and Predictions to the database.

Alert Grouping (Anti-Flood):
Repeated alerts sharing `(src_ip, dst_ip, attack_type)` within `DEDUP_WINDOW_SECONDS`
(default 60s) are grouped into ONE Alert row — updating max risk score, highest severity,
latest timestamp, and grouped event count — so a 200-port scan produces 1 grouped alert
instead of flooding the analyst dashboard with 200 duplicate rows.
"""

import re
import time
from collections import OrderedDict
from datetime import datetime
from typing import Dict, Any, Optional, List, Tuple
from sqlalchemy.orm import Session
from app.database.models import Alert, Prediction, PacketLog
from app.utils.logger import logger

DEDUP_WINDOW_SECONDS = 60.0
MAX_DEDUP_ENTRIES = 10000
_SEVERITY_RANK = {"Low": 1, "Medium": 2, "High": 3}

# Bounded in-memory grouping cache:
# (src_ip, dst_ip, attack_type) -> {"alert_id": int, "first_ts": float, "last_ts": float, "count": int, "max_risk": float, "severity": str, "base_rec": str}
_ACTIVE_ALERT_GROUPS: "OrderedDict[Tuple[str, str, str], Dict[str, Any]]" = OrderedDict()


def reset_alert_dedup() -> None:
    """Clears alert grouping state (used by unit tests)."""
    _ACTIVE_ALERT_GROUPS.clear()


def _prune_dedup_cache(now: float, window_seconds: float = DEDUP_WINDOW_SECONDS) -> None:
    cutoff = now - window_seconds
    while _ACTIVE_ALERT_GROUPS:
        _, entry = next(iter(_ACTIVE_ALERT_GROUPS.items()))
        if entry["last_ts"] < cutoff or len(_ACTIVE_ALERT_GROUPS) > MAX_DEDUP_ENTRIES:
            _ACTIVE_ALERT_GROUPS.popitem(last=False)
        else:
            break


def _format_grouped_rec(base_rec: str, count: int, window_seconds: float) -> str:
    clean = re.sub(r"^\[Grouped: \d+ events? in \d+s\]\s*", "", base_rec or "")
    if count <= 1:
        return clean
    return f"[Grouped: {count} events in {int(window_seconds)}s] {clean}"


def _build_records(raw_flow: Dict[str, Any], inference_result: Dict[str, Any]):
    src_ip = str(raw_flow.get("src_ip", "0.0.0.0"))
    dst_ip = str(raw_flow.get("dst_ip", "0.0.0.0"))
    src_port = int(raw_flow.get("src_port", 0))
    dst_port = int(raw_flow.get("dst_port", 0))
    protocol = str(raw_flow.get("protocol_type", raw_flow.get("protocol", "TCP"))).upper()

    packet_record = PacketLog(
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        packet_length=int(raw_flow.get("src_bytes", 0)) + int(raw_flow.get("dst_bytes", 0)),
        tcp_flags=str(raw_flow.get("flag", "SF")),
    )

    pred_record = Prediction(
        src_ip=src_ip,
        dst_ip=dst_ip,
        protocol=protocol,
        rf_prediction=inference_result["rf_prediction"],
        rf_confidence=inference_result["rf_confidence"],
        autoencoder_mse=inference_result["autoencoder_mse"],
        is_anomaly=inference_result["is_zero_day"],
        final_classification=inference_result["final_classification"],
        risk_score=inference_result["risk_score"],
    )

    alert_record = None
    is_normal = inference_result["final_classification"].lower() == "normal"
    if inference_result["is_threat"] and not is_normal:
        alert_record = Alert(
            attack_type=inference_result["final_classification"],
            risk_score=inference_result["risk_score"],
            severity=inference_result["severity"],
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=protocol,
            recommendation=inference_result["recommendation"],
            is_read=False,
        )
    return packet_record, pred_record, alert_record


def _upsert_grouped_alert(
    db: Session, alert_candidate: Alert, now: float, window_seconds: float = DEDUP_WINDOW_SECONDS
) -> Tuple[Optional[Alert], bool]:
    """Inserts a new alert or merges into an existing grouped alert within `window_seconds`.

    Returns `(alert_obj, is_new)`.
    """
    _prune_dedup_cache(now, window_seconds)
    key = (alert_candidate.src_ip, alert_candidate.dst_ip, alert_candidate.attack_type)

    if key in _ACTIVE_ALERT_GROUPS:
        entry = _ACTIVE_ALERT_GROUPS[key]
        if (now - entry["last_ts"]) <= window_seconds:
            existing = db.query(Alert).filter(Alert.id == entry["alert_id"]).first()
            if existing is not None:
                entry["count"] += 1
                entry["last_ts"] = now
                entry["max_risk"] = max(entry["max_risk"], alert_candidate.risk_score)
                if _SEVERITY_RANK.get(alert_candidate.severity, 0) > _SEVERITY_RANK.get(entry["severity"], 0):
                    entry["severity"] = alert_candidate.severity

                existing.risk_score = entry["max_risk"]
                existing.severity = entry["severity"]
                existing.timestamp = datetime.now()
                existing.recommendation = _format_grouped_rec(
                    entry["base_rec"], entry["count"], window_seconds
                )
                existing.is_read = False
                _ACTIVE_ALERT_GROUPS.move_to_end(key)
                return existing, False
            # Row was deleted externally; fall through and insert fresh
            _ACTIVE_ALERT_GROUPS.pop(key, None)

    # New grouped alert
    db.add(alert_candidate)
    db.flush()  # Populate alert_candidate.id without committing yet
    _ACTIVE_ALERT_GROUPS[key] = {
        "alert_id": alert_candidate.id,
        "first_ts": now,
        "last_ts": now,
        "count": 1,
        "max_risk": alert_candidate.risk_score,
        "severity": alert_candidate.severity,
        "base_rec": alert_candidate.recommendation or "",
    }
    _ACTIVE_ALERT_GROUPS.move_to_end(key)
    return alert_candidate, True


def process_prediction_and_alert(
    db: Session,
    raw_packet: Dict[str, Any],
    inference_result: Dict[str, Any],
    dedup_window_seconds: float = DEDUP_WINDOW_SECONDS,
) -> Optional[Alert]:
    """Saves a single flow prediction and creates/groups an Alert only on real threats/anomalies."""
    now = time.time()
    packet_record, pred_record, alert_candidate = _build_records(raw_packet, inference_result)
    db.add(packet_record)
    db.add(pred_record)

    alert_record = None
    is_new = False
    if alert_candidate is not None:
        alert_record, is_new = _upsert_grouped_alert(db, alert_candidate, now, dedup_window_seconds)

    db.commit()
    if alert_record and is_new:
        db.refresh(alert_record)
        logger.warning(
            f"[Alert Engine] ALERT GENERATED! Type: {alert_record.attack_type}, "
            f"Risk: {alert_record.risk_score}, Src: {alert_record.src_ip}"
        )
    return alert_record


def process_batch_predictions_and_alerts(
    db: Session,
    raw_flows: List[Dict[str, Any]],
    inference_results: List[Dict[str, Any]],
    dedup_window_seconds: float = DEDUP_WINDOW_SECONDS,
) -> int:
    """Persists a batch of flow logs, predictions, and grouped alerts in ONE database commit."""
    if not raw_flows:
        return 0

    now = time.time()
    to_add = []
    new_alerts = 0
    for raw_flow, res in zip(raw_flows, inference_results):
        pkt_rec, pred_rec, alert_candidate = _build_records(raw_flow, res)
        to_add.append(pkt_rec)
        to_add.append(pred_rec)
        if alert_candidate is not None:
            _, is_new = _upsert_grouped_alert(db, alert_candidate, now, dedup_window_seconds)
            if is_new:
                new_alerts += 1

    db.add_all(to_add)
    db.commit()
    if new_alerts:
        logger.warning(
            f"[Alert Engine] Batch committed: {len(raw_flows)} flows, {new_alerts} new grouped alert(s)."
        )
    return new_alerts
