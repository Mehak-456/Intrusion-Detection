"""
Database Connection & Session Factory for RNIDS.
Configures SQLite / PostgreSQL connection pools and seeds accounts strictly from environment variables.
Automatically detects and rotates legacy insecure default passwords ('admin123' / 'analyst123')
when ADMIN_PASSWORD / ANALYST_PASSWORD environment variables are provided.
"""

from typing import Generator
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, Session
from app.config.settings import settings
from app.database.models import Base, User
from app.utils.security import get_password_hash, verify_password
from app.utils.logger import logger

# Known legacy default passwords that must never remain active on a deployment
_INSECURE_DEFAULTS = {
    "admin": "admin123",
    "analyst": "analyst123",
}

# Create SQLAlchemy Engine (supports SQLite locally and PostgreSQL in production)
_is_sqlite = settings.DATABASE_URL.startswith("sqlite")
engine = create_engine(
    settings.DATABASE_URL,
    connect_args={"check_same_thread": False} if _is_sqlite else {},
    pool_pre_ping=True
)

# Session Local factory
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def _sync_or_warn_account(db: Session, username: str, role: str, env_password: str) -> None:
    """Seeds missing accounts from env vars, and rotates or warns about legacy default passwords."""
    insecure_default = _INSECURE_DEFAULTS.get(username)
    user = db.query(User).filter(User.username == username).first()

    if not user:
        if env_password:
            if env_password == insecure_default:
                logger.warning(
                    f"[Security] '{username}' password from environment matches the insecure legacy default. "
                    "Please choose a strong unique password."
                )
            db.add(User(
                username=username,
                hashed_password=get_password_hash(env_password),
                role=role
            ))
            logger.info(f"[Database] Seeded '{username}' account from environment variable.")
        elif username == "admin":
            logger.warning(
                "[Database] No 'admin' account exists and ADMIN_PASSWORD is not set. "
                "Set ADMIN_PASSWORD in your environment to create the admin account."
            )
        return

    # Account already exists — check if it still uses the legacy insecure default password
    if insecure_default and verify_password(insecure_default, user.hashed_password):
        if env_password and env_password != insecure_default:
            user.hashed_password = get_password_hash(env_password)
            logger.warning(
                f"[Security] Rotated insecure default password for existing '{username}' account "
                f"using environment variable."
            )
        else:
            logger.critical(
                f"[Security] CRITICAL: Existing '{username}' account still uses the insecure default password! "
                f"Set a strong {username.upper()}_PASSWORD environment variable and restart to rotate it immediately."
            )


def init_db() -> None:
    """Create all database tables and initialize/audit admin and analyst accounts."""
    Base.metadata.create_all(bind=engine)
    logger.info("[Database] Tables created successfully.")

    db: Session = SessionLocal()
    try:
        _sync_or_warn_account(db, "admin", "admin", settings.ADMIN_PASSWORD)
        _sync_or_warn_account(db, "analyst", "analyst", settings.ANALYST_PASSWORD)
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
