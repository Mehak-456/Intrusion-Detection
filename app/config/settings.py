"""
Application Configuration Settings for RNIDS.
Manages environment variables, model file paths, database connection strings, and security tokens.
"""

import os
from typing import List
from pydantic import BaseModel

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass


def _normalize_database_url(raw_url: str) -> str:
    """Normalize Heroku/Render postgres:// URLs to SQLAlchemy-compatible postgresql://."""
    if raw_url.startswith("postgres://"):
        return raw_url.replace("postgres://", "postgresql://", 1)
    return raw_url


def _require_secret_key() -> str:
    """Load JWT SECRET_KEY strictly from environment variable; never fall back to a hardcoded default."""
    key = os.getenv("SECRET_KEY", "").strip()
    if not key:
        raise RuntimeError(
            "SECRET_KEY environment variable is not set. "
            "Set a strong random SECRET_KEY before starting the application."
        )
    return key


class Settings(BaseModel):
    PROJECT_NAME: str = "Real-Time Network Intrusion Detection System (RNIDS)"
    VERSION: str = "1.0.0"
    API_V1_STR: str = "/api/v1"
    
    # Security & Auth (loaded strictly from environment variable)
    SECRET_KEY: str = _require_secret_key()
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 1440  # 24 hours
    ADMIN_PASSWORD: str = os.getenv("ADMIN_PASSWORD", "").strip()
    ANALYST_PASSWORD: str = os.getenv("ANALYST_PASSWORD", "").strip()

    # CORS Trusted Origins
    CORS_ORIGINS: str = os.getenv(
        "CORS_ORIGINS",
        "https://intrusion-detection-8afm.vercel.app,"
        "https://intrusion-detection-8afm-hozwxl98m-mehak-456s-projects.vercel.app,"
        "http://localhost:5173,http://127.0.0.1:5173,"
        "http://localhost:3000,http://127.0.0.1:3000"
    )

    @property
    def cors_origins_list(self) -> List[str]:
        origins = [orig.strip() for orig in self.CORS_ORIGINS.split(",") if orig.strip()]
        deployed = "https://intrusion-detection-8afm.vercel.app"
        if deployed not in origins:
            origins.append(deployed)
        return origins
    
    # Base Directories
    BASE_DIR: str = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    MODEL_DIR: str = os.path.join(BASE_DIR, "models")
    LOG_DIR: str = os.path.join(BASE_DIR, "logs")
    REPORT_DIR: str = os.path.join(BASE_DIR, "reports")
    
    # Model Artifact Paths
    RF_MODEL_PATH: str = os.path.join(MODEL_DIR, "random_forest.pkl")
    XGB_MODEL_PATH: str = os.path.join(MODEL_DIR, "xgboost.pkl")
    BEST_MODEL_PATH: str = os.path.join(MODEL_DIR, "best_classifier.pkl")
    AUTOENCODER_MODEL_PATH: str = os.path.join(MODEL_DIR, "autoencoder.keras")
    SCALER_PATH: str = os.path.join(MODEL_DIR, "scaler.pkl")
    ENCODER_PATH: str = os.path.join(MODEL_DIR, "label_encoder.pkl")
    FEATURE_NAMES_PATH: str = os.path.join(MODEL_DIR, "feature_names.pkl")
    AUTOENCODER_THRESHOLD_PATH: str = os.path.join(MODEL_DIR, "autoencoder_threshold.pkl")
    
    # Database (SQLite locally; set DATABASE_URL to PostgreSQL in production)
    DATABASE_URL: str = _normalize_database_url(
        os.getenv("DATABASE_URL", f"sqlite:///{os.path.join(BASE_DIR, 'rnids.db')}")
    )
    
    # Packet Capture & Simulation Settings
    DEFAULT_INTERFACE: str = os.getenv("DEFAULT_INTERFACE", "eth0")
    SIMULATION_MODE: bool = os.getenv("SIMULATION_MODE", "true").lower() in ("true", "1", "yes")
    SIMULATION_INTERVAL_SEC: float = float(os.getenv("SIMULATION_INTERVAL_SEC", "1.5"))
    
    # Risk Assessment & Alerts
    ZERO_DAY_RECONSTRUCTION_THRESHOLD: float = 0.05
    HIGH_RISK_THRESHOLD: int = 70
    MEDIUM_RISK_THRESHOLD: int = 30


settings = Settings()

# Ensure required directories exist
os.makedirs(settings.MODEL_DIR, exist_ok=True)
os.makedirs(settings.LOG_DIR, exist_ok=True)
os.makedirs(settings.REPORT_DIR, exist_ok=True)
