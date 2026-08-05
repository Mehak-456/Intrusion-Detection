"""
Centralized Logging Utility for RNIDS.
Provides formatted console and rotating file logs.
"""

import os
import logging
from logging.handlers import RotatingFileHandler
from app.config.settings import settings

LOG_FILE = os.path.join(settings.LOG_DIR, "rnids.log")


def setup_logger(name: str = "RNIDS") -> logging.Logger:
    """Configures and returns a thread-safe logger instance with file rotation."""
    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)
    
    if not logger.handlers:
        # Formatter
        formatter = logging.Formatter(
            "[%(asctime)s] [%(levelname)s] [%(name)s:%(lineno)d] - %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S"
        )
        
        # Console Handler
        ch = logging.StreamHandler()
        ch.setLevel(logging.INFO)
        ch.setFormatter(formatter)
        logger.addHandler(ch)
        
        # Rotating File Handler (max 5 MB per file, keep 3 backups)
        fh = RotatingFileHandler(LOG_FILE, maxBytes=5 * 1024 * 1024, backupCount=3)
        fh.setLevel(logging.INFO)
        fh.setFormatter(formatter)
        logger.addHandler(fh)
        
    return logger


logger = setup_logger()
