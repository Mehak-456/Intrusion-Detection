"""
Packet Sniffer & Simulation Controller API Routes.
Allows starting, stopping, and toggling packet sniffing modes (Live Scapy vs Synthetic Traffic Simulator).
"""

from fastapi import APIRouter, Depends, Query, HTTPException, status
from pydantic import BaseModel
from app.api.auth import get_current_user, require_admin
from app.database.models import User
from app.packet_capture.sniffer import live_sniffer
from app.packet_capture.simulator import simulator
from app.utils.logger import logger

router = APIRouter(prefix="/capture", tags=["Capture Controls"])


class CaptureStatusResponse(BaseModel):
    mode: str  # "simulation", "live", or "stopped"
    is_active: bool
    live_running: bool
    simulation_running: bool
    packets_processed: int
    packets_enqueued: int = 0
    packets_dropped: int = 0
    packets_ignored: int = 0
    ghost_packets_ignored: int = 0
    flows_evicted: int = 0
    queue_depth: int = 0
    active_flows: int = 0
    flows_completed: int = 0
    flows_scored: int = 0


@router.get("/status", response_model=CaptureStatusResponse)
def get_capture_status(current_user: User = Depends(get_current_user)):
    """Returns status and flow/queue telemetry of live sniffer and simulator threads."""
    sim_running = simulator.is_running
    live_running = live_sniffer.is_running

    if live_running:
        mode = "live"
    elif sim_running:
        mode = "simulation"
    else:
        mode = "stopped"

    stats = live_sniffer.get_stats()
    return CaptureStatusResponse(
        mode=mode,
        is_active=bool(live_running or sim_running),
        live_running=live_running,
        simulation_running=sim_running,
        packets_processed=simulator.packet_count,
        **stats,
    )


@router.post("/start")
def start_capture_engine(
    mode: str = Query("simulation", pattern="^(simulation|live)$"),
    interval: float = Query(1.5, ge=0.2, le=10.0),
    current_user: User = Depends(require_admin)
):
    """Starts traffic capture or simulation engine."""
    if mode == "live":
        simulator.stop()
        started = live_sniffer.start()
        if not started:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=live_sniffer.last_error or "Failed to start Scapy live sniffer. Ensure Npcap / libpcap and Administrator privileges are enabled."
            )
        return {"status": "success", "message": "Live Scapy sniffer started."}
    else:
        live_sniffer.stop()
        started = simulator.start(interval=interval)
        return {"status": "success", "message": f"Real-time traffic simulator started (Interval: {interval}s)."}


@router.post("/stop")
def stop_capture_engine(current_user: User = Depends(require_admin)):
    """Stops both live sniffer and simulator background threads."""
    live_sniffer.stop()
    simulator.stop()
    return {"status": "success", "message": "Traffic capture engine stopped."}
