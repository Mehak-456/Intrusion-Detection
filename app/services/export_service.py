"""
Report Export Utility Service for RNIDS.
Generates downloadable CSV and JSON files for security alerts, traffic metrics, and threat logs.
"""

import io
import csv
import json
from typing import List, Dict, Any
from sqlalchemy.orm import Session
from app.database.models import Alert, Prediction


def export_alerts_to_csv(db: Session) -> str:
    """Exports all stored security alerts to CSV formatted string."""
    alerts = db.query(Alert).order_by(Alert.timestamp.desc()).all()
    output = io.StringIO()
    writer = csv.writer(output)
    
    # Header
    writer.writerow([
        "ID", "Timestamp", "Attack Type", "Risk Score", "Severity",
        "Source IP", "Source Port", "Destination IP", "Destination Port",
        "Protocol", "Recommendation", "Status"
    ])
    
    for a in alerts:
        writer.writerow([
            a.id, a.timestamp.strftime("%Y-%m-%d %H:%M:%S") if a.timestamp else "",
            a.attack_type, a.risk_score, a.severity,
            a.src_ip, a.src_port, a.dst_ip, a.dst_port,
            a.protocol, a.recommendation, "Read" if a.is_read else "Unread"
        ])
        
    return output.getvalue()


def export_alerts_to_json(db: Session) -> List[Dict[str, Any]]:
    """Exports all stored security alerts as structured JSON list."""
    alerts = db.query(Alert).order_by(Alert.timestamp.desc()).all()
    return [
        {
            "id": a.id,
            "timestamp": a.timestamp.strftime("%Y-%m-%d %H:%M:%S") if a.timestamp else "",
            "attack_type": a.attack_type,
            "risk_score": a.risk_score,
            "severity": a.severity,
            "src_ip": a.src_ip,
            "src_port": a.src_port,
            "dst_ip": a.dst_ip,
            "dst_port": a.dst_port,
            "protocol": a.protocol,
            "recommendation": a.recommendation,
            "is_read": a.is_read
        }
        for a in alerts
    ]
