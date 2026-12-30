"""
Statistics & Model Performance Metrics API Routes.
Provides threat distributions, risk gauges, model evaluation metrics, and historical trend data for the React dashboard.
"""

import os
import json
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from sqlalchemy import func, text
from typing import Dict, Any, List
from datetime import datetime, timedelta, timezone
from app.api.auth import get_current_user
from app.database.connection import get_db
from app.database.models import Alert, Prediction, PacketLog, User
from app.config.settings import settings
from app.ml.pipeline import pipeline

try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False

router = APIRouter(tags=["Statistics & Metrics"])


@router.get("/statistics")
def get_dashboard_statistics(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
) -> Dict[str, Any]:
    """Provides high-level dashboard metrics: total packets, alerts, active risk level, attack breakdown."""
    total_packets = db.query(PacketLog).count()
    total_alerts = db.query(Alert).count()
    high_alerts = db.query(Alert).filter(Alert.severity == "High").count()
    medium_alerts = db.query(Alert).filter(Alert.severity == "Medium").count()
    low_alerts = db.query(Alert).filter(Alert.severity == "Low").count()
    
    # Recent Risk Trend (None when no packets/alerts recorded yet — never a placeholder number)
    recent_alerts = db.query(Alert).order_by(Alert.timestamp.desc()).limit(10).all()
    if recent_alerts:
        avg_risk = round(sum([a.risk_score for a in recent_alerts]) / len(recent_alerts), 1)
    elif total_packets > 0:
        avg_risk = 0.0
    else:
        avg_risk = None

    # Attack Distribution Breakdown
    attack_counts = (
        db.query(Alert.attack_type, func.count(Alert.id))
        .group_by(Alert.attack_type)
        .all()
    )
    attack_distribution = [{"name": atype, "value": count} for atype, count in attack_counts]

    # Protocol Distribution
    proto_counts = (
        db.query(PacketLog.protocol, func.count(PacketLog.id))
        .group_by(PacketLog.protocol)
        .all()
    )
    protocol_distribution = [{"name": proto, "value": count} for proto, count in proto_counts]

    return {
        "total_packets": total_packets,
        "total_alerts": total_alerts,
        "high_alerts": high_alerts,
        "medium_alerts": medium_alerts,
        "low_alerts": low_alerts,
        "current_risk_score": avg_risk,
        "attack_distribution": attack_distribution,
        "protocol_distribution": protocol_distribution
    }


@router.get("/metrics/models")
def get_model_performance_metrics(
    current_user: User = Depends(get_current_user)
) -> Dict[str, Any]:
    """Returns evaluated model training report for the active MODEL_DIR, plus optional CTU-IDSEVAL-6 report."""
    report_file = settings.resolved_metrics_report_path
    if os.path.exists(report_file):
        with open(report_file, "r") as f:
            data = json.load(f)
        data["active_model_dir"] = os.path.basename(os.path.normpath(settings.MODEL_DIR))
        data["active_report_file"] = os.path.basename(report_file)
        ctu_file = os.path.join(settings.REPORT_DIR, "ctu_idseval6_eval.json")
        if os.path.exists(ctu_file) and "ctu_idseval6_eval" not in data:
            with open(ctu_file, "r") as cf:
                data["ctu_idseval6_eval"] = json.load(cf)
        return data

    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=(
            f"Model evaluation report not found at {os.path.basename(report_file)}. "
            "Run training/train_models.py or import reports from Kaggle."
        )
    )


@router.get("/health")
def get_system_health(db: Session = Depends(get_db)):
    """Returns system operational metrics: CPU usage, RAM memory, ML model state, DB status."""
    if HAS_PSUTIL:
        memory = psutil.virtual_memory()
        cpu_pct = psutil.cpu_percent(interval=None)
        mem_pct = memory.percent
        mem_avail = round(memory.available / (1024 * 1024), 2)
    else:
        cpu_pct = None
        mem_pct = None
        mem_avail = None

    db_connected = False
    try:
        db.execute(text("SELECT 1"))
        db_connected = True
    except Exception:
        db_connected = False

    return {
        "status": "healthy" if db_connected else "degraded",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "cpu_percent": cpu_pct,
        "memory_percent": mem_pct,
        "memory_available_mb": mem_avail,
        "ml_pipeline_ready": pipeline.is_ready,
        "database_connected": db_connected
    }
