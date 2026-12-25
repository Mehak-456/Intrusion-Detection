"""
Main Application Entry Point for Real-Time Network Intrusion Detection System (RNIDS).
Configures FastAPI, CORS Middleware, Router Registration, and Application Lifespan Events.
"""

from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.config.settings import settings
from app.database.connection import init_db
from app.ml.pipeline import pipeline
from app.packet_capture.simulator import simulator
from app.utils.logger import logger

# Import API Routers
from app.api.auth import router as auth_router
from app.api.predict import router as predict_router
from app.api.alerts import router as alerts_router
from app.api.packets import router as packets_router
from app.api.capture import router as capture_router
from app.api.statistics import router as stats_router
from app.api.logs import router as logs_router


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application Lifespan Manager: handles startup initialization and shutdown cleanup."""
    logger.info("==================================================")
    logger.info(f" Starting {settings.PROJECT_NAME} v{settings.VERSION}")
    logger.info("==================================================")
    
    # 1. Initialize SQLite Database & Tables
    init_db()
    
    # 2. Load ML Pipeline Models
    pipeline.load_pipeline()
    
    # 3. Start real-time traffic simulator for immediate demonstration
    if settings.SIMULATION_MODE:
        simulator.start(interval=settings.SIMULATION_INTERVAL_SEC)
        
    yield
    
    # Clean Shutdown
    logger.info("[Main] Shutting down background tasks...")
    simulator.stop()
    logger.info("[Main] Application shutdown complete.")


app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    description="A Hybrid Real-Time Network Intrusion Detection System blending Random Forest signature detection with Deep Autoencoder zero-day anomaly detection.",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan
)

# CORS Middleware (explicit trusted origins for production Vercel frontend and local development)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_origin_regex=r"https://.*\.vercel\.app",
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"],
    allow_headers=["*"],
    expose_headers=["*"],
)

# Register API v1 Routers
app.include_router(auth_router, prefix=settings.API_V1_STR)
app.include_router(predict_router, prefix=settings.API_V1_STR)
app.include_router(alerts_router, prefix=settings.API_V1_STR)
app.include_router(packets_router, prefix=settings.API_V1_STR)
app.include_router(capture_router, prefix=settings.API_V1_STR)
app.include_router(stats_router, prefix=settings.API_V1_STR)
app.include_router(logs_router, prefix=settings.API_V1_STR)


@app.get("/")
def root_status_check():
    """Root status endpoint."""
    return {
        "project": settings.PROJECT_NAME,
        "version": settings.VERSION,
        "status": "online",
        "docs_url": "/docs",
        "simulation_mode": simulator.is_running
    }


@app.get("/health")
def render_health_check():
    """Top-level production health check endpoint for Render monitoring."""
    return {
        "status": "ok",
        "service": "RNIDS backend",
        "version": settings.VERSION,
        "ml_pipeline_ready": pipeline.is_ready
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app.main:app", host="127.0.0.1", port=8000, reload=True)
