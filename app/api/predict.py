"""
Real-Time Network Packet Prediction API Routes.
Accepts raw packet feature inputs and returns hybrid ML classification, confidence, and risk score.
"""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from pydantic import BaseModel, ConfigDict, Field
from typing import Dict, Any, Optional
from app.api.auth import get_current_user
from app.database.connection import get_db
from app.database.models import User
from app.ml.pipeline import pipeline
from app.services.alert_engine import process_prediction_and_alert
from app.utils.logger import logger

router = APIRouter(prefix="/predict", tags=["ML Predictions"])


class PacketPredictionRequest(BaseModel):
    model_config = ConfigDict(extra="allow")

    src_ip: Optional[str] = "192.168.1.105"
    dst_ip: Optional[str] = "10.0.0.1"
    src_port: Optional[int] = 54321
    dst_port: Optional[int] = 80
    duration: Optional[float] = 0.0
    protocol_type: Optional[str] = "tcp"
    service: Optional[str] = "http"
    flag: Optional[str] = "SF"
    src_bytes: Optional[int] = 450
    dst_bytes: Optional[int] = 2300
    land: Optional[int] = 0
    wrong_fragment: Optional[int] = 0
    urgent: Optional[int] = 0
    hot: Optional[int] = 0
    num_failed_logins: Optional[int] = 0
    logged_in: Optional[int] = 1
    num_compromised: Optional[int] = 0
    root_shell: Optional[int] = 0
    su_attempted: Optional[int] = 0
    num_root: Optional[int] = 0
    num_file_creations: Optional[int] = 0
    num_shells: Optional[int] = 0
    num_access_files: Optional[int] = 0
    num_outbound_cmds: Optional[int] = 0
    is_host_login: Optional[int] = 0
    is_guest_login: Optional[int] = 0
    count: Optional[int] = 5
    srv_count: Optional[int] = 5
    serror_rate: Optional[float] = 0.0
    srv_serror_rate: Optional[float] = 0.0
    rerror_rate: Optional[float] = 0.0
    srv_rerror_rate: Optional[float] = 0.0
    same_srv_rate: Optional[float] = 1.0
    diff_srv_rate: Optional[float] = 0.0
    srv_diff_host_rate: Optional[float] = 0.0
    dst_host_count: Optional[int] = 25
    dst_host_srv_count: Optional[int] = 25
    dst_host_same_srv_rate: Optional[float] = 1.0
    dst_host_diff_srv_rate: Optional[float] = 0.0
    dst_host_same_src_port_rate: Optional[float] = 0.5
    dst_host_srv_diff_host_rate: Optional[float] = 0.0
    dst_host_serror_rate: Optional[float] = 0.0
    dst_host_srv_serror_rate: Optional[float] = 0.0
    dst_host_rerror_rate: Optional[float] = 0.0
    dst_host_srv_rerror_rate: Optional[float] = 0.0


class PredictionResponse(BaseModel):
    status: str = "success"
    final_classification: str
    threat_category: str
    is_threat: bool
    rf_prediction: str
    rf_confidence: float
    autoencoder_mse: float
    autoencoder_threshold: float
    is_zero_day: bool
    risk_score: float
    severity: str
    recommendation: str
    class_probabilities: Dict[str, float]


@router.post("", response_model=PredictionResponse)
def predict_network_packet(
    packet_req: PacketPredictionRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Evaluates network packet features using the hybrid ML pipeline and stores records in the database."""
    if not pipeline.is_ready:
        if not pipeline.load_pipeline():
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="ML pipeline models are not loaded. Please run model training first."
            )

    raw_features = packet_req.model_dump()
    try:
        inference_result = pipeline.predict_packet(raw_features)
        process_prediction_and_alert(db, raw_features, inference_result)
        
        return PredictionResponse(
            status="success",
            final_classification=inference_result["final_classification"],
            threat_category=inference_result["threat_category"],
            is_threat=inference_result["is_threat"],
            rf_prediction=inference_result["rf_prediction"],
            rf_confidence=inference_result["rf_confidence"],
            autoencoder_mse=inference_result["autoencoder_mse"],
            autoencoder_threshold=inference_result["autoencoder_threshold"],
            is_zero_day=inference_result["is_zero_day"],
            risk_score=inference_result["risk_score"],
            severity=inference_result["severity"],
            recommendation=inference_result["recommendation"],
            class_probabilities=inference_result["class_probabilities"]
        )
    except Exception as e:
        logger.error(f"[API Predict] Failed prediction execution: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Inference error: {str(e)}"
        )
