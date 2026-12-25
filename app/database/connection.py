"""
Database Connection & Session Factory for RNIDS.
Configures SQLite / PostgreSQL connection pools and seeds initial admin/analyst credentials.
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
    """Create all database tables and seed default admin/analyst users."""
    Base.metadata.create_all(bind=engine)
    logger.info("[Database] Tables created successfully.")
    
    db: Session = SessionLocal()
    try:
        # Seed Admin User if not exists
        admin_user = db.query(User).filter(User.username == "admin").first()
        if not admin_user:
            admin_user = User(
                username="admin",
                hashed_password=get_password_hash("admin123"),
                role="admin"
            )
            db.add(admin_user)
            
        # Seed Analyst User if not exists
        analyst_user = db.query(User).filter(User.username == "analyst").first()
        if not analyst_user:
            analyst_user = User(
                username="analyst",
                hashed_password=get_password_hash("analyst123"),
                role="analyst"
            )
            db.add(analyst_user)
            
        db.commit()
        logger.info("[Database] Default users seeded (admin/admin123, analyst/analyst123).")
    except Exception as e:
        db.rollback()
        logger.error(f"[Database] Error seeding database: {e}")
    finally:
        db.close()


def get_db() -> Generator[Session, None, None]:
    """FastAPI Dependency for database session injection."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
