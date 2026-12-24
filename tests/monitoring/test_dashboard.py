
from pathlib import Path

import streamlit as st
from streamlit.testing.v1 import AppTest

from modules.monitoring import storage


PROJECT_ROOT = Path(__file__).resolve().parents[2]

DASHBOARD_PATH = (
    PROJECT_ROOT
    / "modules"
    / "monitoring"
    / "dashboard"
    / "app.py"
)


def test_dashboard_loads_with_empty_database(tmp_path, monkeypatch):
    """Dashboard should load without crashing when no events exist."""

    database_path = tmp_path / "test_monitoring.db"

    monkeypatch.setattr(
        storage,
        "DATABASE_PATH",
        database_path,
    )

    storage.initialize_database()
    st.cache_data.clear()

    app = AppTest.from_file(str(DASHBOARD_PATH))
    app.run(timeout=10)

    assert not app.exception

    assert any(
        "No security events found" in element.value
        for element in app.info
    )

from modules.monitoring.dashboard.dashboard_helpers import (
    load_dashboard_events,
)


def test_dashboard_handles_database_loading_failure():
    """Database initialization failure should be raised to the caller."""

    def mock_initialize_database():
        raise RuntimeError("Database connection failed")

    def mock_get_security_events(limit=1000):
        return []

    try:
        load_dashboard_events(
            mock_initialize_database,
            mock_get_security_events,
        )
        assert False, "Expected database error was not raised"

    except RuntimeError as error:
        assert str(error) == "Database connection failed"

