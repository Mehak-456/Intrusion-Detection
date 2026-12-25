"""
Pytest configuration ensuring project root is in sys.path and tests have an isolated
ephemeral SECRET_KEY & SQLite DB rather than touching production state.
"""

import sys
import os
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Provide isolated test defaults if not explicitly configured in environment
os.environ.setdefault("SECRET_KEY", "pytest-ephemeral-secret-key-not-for-production")
os.environ.setdefault("ADMIN_PASSWORD", "test-admin-password-123")
os.environ.setdefault("ANALYST_PASSWORD", "test-analyst-password-123")
if "DATABASE_URL" not in os.environ:
    _tmp_db_dir = tempfile.mkdtemp(prefix="rnids_pytest_")
    os.environ["DATABASE_URL"] = f"sqlite:///{os.path.join(_tmp_db_dir, 'test_rnids.db')}"
os.environ.setdefault("SIMULATION_MODE", "false")
