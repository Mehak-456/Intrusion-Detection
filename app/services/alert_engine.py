"""
Alert Generation & Notification Engine for RNIDS.
Evaluates prediction results and persists Security Alerts and Predictions to the database.
Supports high-throughput batched commits (`process_batch_predictions_and_alerts`) for live queue workers.
"""

from typing import Dict, Any, Optional, List
from sqlalchemy.orm import Session
from app.database.models import Alert, Prediction, PacketLog
from app.utils.logger import logger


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


def process_prediction_and_alert(
    db: Session,
    raw_packet: Dict[str, Any],
    inference_result: Dict[str, Any],
) -> Optional[Alert]:
    """Saves a single flow prediction and creates an Alert only on real threats/anomalies."""
    packet_record, pred_record, alert_record = _build_records(raw_packet, inference_result)
    db.add(packet_record)
    db.add(pred_record)
    if alert_record:
        db.add(alert_record)
        logger.warning(
            f"[Alert Engine] ALERT GENERATED! Type: {alert_record.attack_type}, "
            f"Risk: {alert_record.risk_score}, Src: {alert_record.src_ip}"
        )
    db.commit()
    if alert_record:
        db.refresh(alert_record)
    return alert_record


def process_batch_predictions_and_alerts(
    db: Session,
    raw_flows: List[Dict[str, Any]],
    inference_results: List[Dict[str, Any]],
) -> int:
    """Persists a batch of flow logs, predictions, and alerts in ONE database commit."""
    if not raw_flows:
        return 0

    to_add = []
    alerts_created = 0
    for raw_flow, res in zip(raw_flows, inference_results):
        pkt_rec, pred_rec, alert_rec = _build_records(raw_flow, res)
        to_add.append(pkt_rec)
        to_add.append(pred_rec)
        if alert_rec is not None:
            to_add.append(alert_rec)
            alerts_created += 1

    db.add_all(to_add)
    db.commit()
    if alerts_created:
        logger.warning(f"[Alert Engine] Batch committed: {len(raw_flows)} flows, {alerts_created} alert(s).")
    return alerts_created
