"""
Application Configuration Settings for RNIDS.
Manages environment variables, model file paths, database connection strings, and security tokens.
"""

import os
from pydantic import BaseModel


class Settings(BaseModel):
    PROJECT_NAME: str = "Real-Time Network Intrusion Detection System (RNIDS)"
    VERSION: str = "1.0.0"
    API_V1_STR: str = "/api/v1"
    
    # Security & Auth
    SECRET_KEY: str = os.getenv("SECRET_KEY", "rnids_super_secret_jwt_key_2026_btech_project")
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 1440  # 24 hours
    
    # Base Directories
    BASE_DIR: str = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    MODEL_DIR: str = os.path.join(BASE_DIR, "models")
    LOG_DIR: str = os.path.join(BASE_DIR, "logs")
    REPORT_DIR: str = os.path.join(BASE_DIR, "reports")
    
    # Model Artifact Paths
    RF_MODEL_PATH: str = os.path.join(MODEL_DIR, "random_forest.pkl")
    AUTOENCODER_MODEL_PATH: str = os.path.join(MODEL_DIR, "autoencoder.keras")
    SCALER_PATH: str = os.path.join(MODEL_DIR, "scaler.pkl")
    ENCODER_PATH: str = os.path.join(MODEL_DIR, "label_encoder.pkl")
    FEATURE_NAMES_PATH: str = os.path.join(MODEL_DIR, "feature_names.pkl")
    AUTOENCODER_THRESHOLD_PATH: str = os.path.join(MODEL_DIR, "autoencoder_threshold.pkl")
    
    # Database
    DATABASE_URL: str = os.getenv("DATABASE_URL", f"sqlite:///{os.path.join(BASE_DIR, 'rnids.db')}")
    
    # Packet Capture & Simulation Settings
    DEFAULT_INTERFACE: str = "eth0"
    SIMULATION_MODE: bool = True  # Default to True for seamless demonstration
    SIMULATION_INTERVAL_SEC: float = 1.5  # Seconds between simulated packets
    
    # Risk Assessment & Alerts
    ZERO_DAY_RECONSTRUCTION_THRESHOLD: float = 0.05
    HIGH_RISK_THRESHOLD: int = 70
    MEDIUM_RISK_THRESHOLD: int = 30


settings = Settings()

# Ensure required directories exist
os.makedirs(settings.MODEL_DIR, exist_ok=True)
os.makedirs(settings.LOG_DIR, exist_ok=True)
os.makedirs(settings.REPORT_DIR, exist_ok=True)
