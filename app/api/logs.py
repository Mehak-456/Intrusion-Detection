"""
System Diagnostics Log Viewer API Route.
Reads latest application runtime logs from file storage for dashboard troubleshooting.
"""

import os
from fastapi import APIRouter, Depends, Query
from app.api.auth import require_admin
from app.database.models import User
from app.config.settings import settings
from app.utils.logger import LOG_FILE

router = APIRouter(prefix="/logs", tags=["System Logs"])


@router.get("")
def read_system_logs(
    lines: int = Query(100, ge=10, le=1000),
    current_user: User = Depends(require_admin)
):
    """Returns the last N lines of system execution log."""
    if not os.path.exists(LOG_FILE):
        return {"logs": ["No log file generated yet."]}
        
    try:
        with open(LOG_FILE, "r") as f:
            all_lines = f.readlines()
            recent_lines = all_lines[-lines:]
            return {"logs": [line.strip() for line in recent_lines]}
    except Exception as e:
        return {"logs": [f"Error reading log file: {str(e)}"]}
