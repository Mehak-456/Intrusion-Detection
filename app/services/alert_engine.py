"""
Alert Generation & Notification Engine for RNIDS.
Evaluates prediction results and persists Security Alerts and Predictions to the SQLite database.
"""

from typing import Dict, Any, Optional
from sqlalchemy.orm import Session
from app.database.models import Alert, Prediction, PacketLog
from app.utils.logger import logger


def process_prediction_and_alert(
    db: Session,
    raw_packet: Dict[str, Any],
    inference_result: Dict[str, Any]
) -> Optional[Alert]:
    """Saves prediction details and creates a Security Alert if threat detected or risk score > 30."""
    src_ip = str(raw_packet.get("src_ip", "192.168.1.100"))
    dst_ip = str(raw_packet.get("dst_ip", "10.0.0.1"))
    src_port = int(raw_packet.get("src_port", 0))
    dst_port = int(raw_packet.get("dst_port", 0))
    protocol = str(raw_packet.get("protocol_type", raw_packet.get("protocol", "TCP"))).upper()
    
    # 1. Log Raw Packet Metadata
    packet_record = PacketLog(
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        packet_length=int(raw_packet.get("src_bytes", 0)) + int(raw_packet.get("dst_bytes", 0)),
        tcp_flags=str(raw_packet.get("flag", "SF"))
    )
    db.add(packet_record)

    # 2. Log Prediction Outcome
    pred_record = Prediction(
        src_ip=src_ip,
        dst_ip=dst_ip,
        protocol=protocol,
        rf_prediction=inference_result["rf_prediction"],
        rf_confidence=inference_result["rf_confidence"],
        autoencoder_mse=inference_result["autoencoder_mse"],
        is_anomaly=inference_result["is_zero_day"],
        final_classification=inference_result["final_classification"],
        risk_score=inference_result["risk_score"]
    )
    db.add(pred_record)

    # 3. Create Alert only when hybrid pipeline flags a threat / anomaly (never on normal traffic)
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
            is_read=False
        )
        db.add(alert_record)
        logger.warning(f"[Alert Engine] ALERT GENERATED! Type: {inference_result['final_classification']}, Risk: {inference_result['risk_score']}, Src: {src_ip}")

    db.commit()
    if alert_record:
        db.refresh(alert_record)
    return alert_record
