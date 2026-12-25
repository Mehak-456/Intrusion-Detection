"""
Database Connection & Session Factory for RNIDS.
Configures SQLite / PostgreSQL connection pools and seeds accounts strictly from environment variables.
"""

from typing import Generator
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, Session
from app.config.settings import settings
from app.database.models import Base, User
from app.utils.security import get_password_hash
from app.utils.logger import logger

# Create SQLAlchemy Engine (supports SQLite locally and PostgreSQL in production)
_is_sqlite = settings.DATABASE_URL.startswith("sqlite")
engine = create_engine(
    settings.DATABASE_URL,
    connect_args={"check_same_thread": False} if _is_sqlite else {},
    pool_pre_ping=True
)

# Session Local factory
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def init_db() -> None:
    """Create all database tables and seed initial users strictly from env vars (no default passwords)."""
    Base.metadata.create_all(bind=engine)
    logger.info("[Database] Tables created successfully.")

    db: Session = SessionLocal()
    try:
        # Seed Admin user only when ADMIN_PASSWORD is provided via environment
        admin_user = db.query(User).filter(User.username == "admin").first()
        if not admin_user:
            if settings.ADMIN_PASSWORD:
                db.add(User(
                    username="admin",
                    hashed_password=get_password_hash(settings.ADMIN_PASSWORD),
                    role="admin"
                ))
                logger.info("[Database] Seeded 'admin' account from ADMIN_PASSWORD environment variable.")
            else:
                logger.warning(
                    "[Database] No 'admin' account exists and ADMIN_PASSWORD is not set. "
                    "Set ADMIN_PASSWORD in your environment to create the admin account."
                )

        # Seed Analyst user only when ANALYST_PASSWORD is provided via environment
        analyst_user = db.query(User).filter(User.username == "analyst").first()
        if not analyst_user and settings.ANALYST_PASSWORD:
            db.add(User(
                username="analyst",
                hashed_password=get_password_hash(settings.ANALYST_PASSWORD),
                role="analyst"
            ))
            logger.info("[Database] Seeded 'analyst' account from ANALYST_PASSWORD environment variable.")

        db.commit()
    except Exception as e:
        db.rollback()
        logger.error(f"[Database] Error initializing database: {e}")
    finally:
        db.close()


def get_db() -> Generator[Session, None, None]:
    """FastAPI Dependency for database session injection."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
