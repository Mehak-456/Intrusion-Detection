"""
Security Alerts API Routes for RNIDS.
Supports querying, searching, filtering by severity/IP, deleting alerts, and exporting reports to CSV/JSON.
"""

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy.orm import Session
from pydantic import BaseModel, ConfigDict
from typing import List, Optional
from datetime import datetime
from app.database.connection import get_db
from app.database.models import Alert, User
from app.api.auth import get_current_user, require_admin
from app.services.export_service import export_alerts_to_csv, export_alerts_to_json

router = APIRouter(prefix="/alerts", tags=["Security Alerts"])


class AlertResponse(BaseModel):
    id: int
    timestamp: datetime
    attack_type: str
    risk_score: float
    severity: str
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    recommendation: Optional[str]
    is_read: bool

    model_config = ConfigDict(from_attributes=True)


@router.get("", response_model=List[AlertResponse])
def get_alerts(
    severity: Optional[str] = Query(None, description="Filter by High, Medium, or Low"),
    search: Optional[str] = Query(None, description="Search by IP or Attack Type"),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Retrieves paginated security alerts with optional search & severity filtering."""
    query = db.query(Alert)
    
    if severity:
        query = query.filter(Alert.severity.ilike(severity))
        
    if search:
        search_pattern = f"%{search}%"
        query = query.filter(
            (Alert.src_ip.ilike(search_pattern)) |
            (Alert.dst_ip.ilike(search_pattern)) |
            (Alert.attack_type.ilike(search_pattern))
        )
        
    alerts = query.order_by(Alert.timestamp.desc()).offset(offset).limit(limit).all()
    return alerts


@router.put("/{alert_id}/read", response_model=AlertResponse)
def mark_alert_as_read(
    alert_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Marks a specific security alert as acknowledged/read."""
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")
    alert.is_read = True
    db.commit()
    db.refresh(alert)
    return alert


@router.delete("/{alert_id}")
def delete_alert(
    alert_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin)
):
    """Deletes a security alert from the database."""
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")
    db.delete(alert)
    db.commit()
    return {"status": "success", "message": f"Alert {alert_id} deleted."}


@router.get("/export/csv")
def download_alerts_csv(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Exports all security alerts as downloadable CSV file."""
    csv_content = export_alerts_to_csv(db)
    return Response(
        content=csv_content,
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=rnids_security_alerts.csv"}
    )


@router.get("/export/json")
def download_alerts_json(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Exports all security alerts as structured JSON payload."""
    json_data = export_alerts_to_json(db)
    return json_data
