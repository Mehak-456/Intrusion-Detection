"""
Packet Log Inspection API Routes.
Provides access to raw packet logs captured by live interface or simulator.
"""

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from pydantic import BaseModel, ConfigDict
from typing import List
from datetime import datetime
from app.api.auth import get_current_user
from app.database.connection import get_db
from app.database.models import PacketLog, User

router = APIRouter(prefix="/packets", tags=["Packet Capture"])


class PacketLogResponse(BaseModel):
    id: int
    timestamp: datetime
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    packet_length: int
    tcp_flags: str

    model_config = ConfigDict(from_attributes=True)


@router.get("", response_model=List[PacketLogResponse])
def get_recent_packet_logs(
    limit: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Retrieves recent captured network packet logs."""
    packets = db.query(PacketLog).order_by(PacketLog.timestamp.desc()).limit(limit).all()
    return packets
