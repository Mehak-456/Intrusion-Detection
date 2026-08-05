"""
SQLAlchemy Database ORM Models for RNIDS.
Defines tables for Users, Alerts, Predictions, Packets, and System Logs using local device timestamp.
"""

from datetime import datetime
from sqlalchemy import Column, Integer, String, Float, DateTime, Boolean, Text
from sqlalchemy.orm import declarative_base

Base = declarative_base()


class User(Base):
    """User account model for JWT authentication and role-based access control."""
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(50), unique=True, index=True, nullable=False)
    hashed_password = Column(String(255), nullable=False)
    role = Column(String(20), default="analyst", nullable=False)  # "admin" or "analyst"
    created_at = Column(DateTime, default=datetime.now)


class Alert(Base):
    """Security alert generated when network traffic triggers a threat or zero-day anomaly."""
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.now, index=True)
    attack_type = Column(String(50), nullable=False, index=True)
    risk_score = Column(Float, nullable=False)
    severity = Column(String(20), nullable=False, index=True)  # "Low", "Medium", "High"
    src_ip = Column(String(50), nullable=False, index=True)
    dst_ip = Column(String(50), nullable=False)
    src_port = Column(Integer, default=0)
    dst_port = Column(Integer, default=0)
    protocol = Column(String(20), default="TCP")
    recommendation = Column(Text, nullable=True)
    is_read = Column(Boolean, default=False)


class Prediction(Base):
    """Prediction log capturing model outputs (Random Forest + Autoencoder)."""
    __tablename__ = "predictions"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.now, index=True)
    src_ip = Column(String(50), nullable=False)
    dst_ip = Column(String(50), nullable=False)
    protocol = Column(String(20), nullable=False)
    rf_prediction = Column(String(50), nullable=False)
    rf_confidence = Column(Float, nullable=False)
    autoencoder_mse = Column(Float, nullable=False)
    is_anomaly = Column(Boolean, default=False)
    final_classification = Column(String(50), nullable=False)
    risk_score = Column(Float, nullable=False)


class PacketLog(Base):
    """Raw network packet metadata captured by Scapy or simulated sniffer."""
    __tablename__ = "packet_logs"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.now, index=True)
    src_ip = Column(String(50), nullable=False)
    dst_ip = Column(String(50), nullable=False)
    src_port = Column(Integer, default=0)
    dst_port = Column(Integer, default=0)
    protocol = Column(String(20), nullable=False)
    packet_length = Column(Integer, default=0)
    tcp_flags = Column(String(20), default="")


class SystemLog(Base):
    """Application system runtime logs."""
    __tablename__ = "system_logs"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.now, index=True)
    level = Column(String(20), nullable=False)
    module = Column(String(50), nullable=False)
    message = Column(Text, nullable=False)
