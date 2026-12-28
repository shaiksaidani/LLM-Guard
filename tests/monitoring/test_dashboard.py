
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

from modules.monitoring.dashboard.dashboard_helpers import (
    calculate_dlp_statistics,
)


def test_calculate_dlp_statistics():
    """Calculate DLP scans, detections, categories, and risk levels."""

    events = [
        {
            "module": "DLP",
            "dlp_sensitive_data_detected": True,
            "dlp_categories": ["EMAIL", "API_KEY"],
            "dlp_risk_level": "CRITICAL",
        },
        {
            "module": "DLP",
            "dlp_sensitive_data_detected": False,
            "dlp_categories": [],
            "dlp_risk_level": "LOW",
        },
        {
            "module": "THREAT_DETECTION",
            "dlp_sensitive_data_detected": True,
            "dlp_categories": ["AADHAAR"],
            "dlp_risk_level": "HIGH",
        },
    ]

    result = calculate_dlp_statistics(events)

    assert result["total_scans"] == 2
    assert result["detected_scans"] == 1
    assert result["clean_scans"] == 1
    assert result["categories"] == {
        "EMAIL": 1,
        "API_KEY": 1,
    }
    assert result["risk_levels"] == {
        "CRITICAL": 1,
        "LOW": 1,
    }


def test_calculate_dlp_statistics_with_empty_events():
    """Return zero counts when no events exist."""

    result = calculate_dlp_statistics([])

    assert result == {
        "total_scans": 0,
        "detected_scans": 0,
        "clean_scans": 0,
        "categories": {},
        "risk_levels": {},
    }


def test_calculate_dlp_statistics_with_missing_metadata():
    """Handle older DLP events without optional metadata."""

    events = [
        {"module": "DLP"},
        {"module": "DLP", "dlp_sensitive_data_detected": None},
    ]

    result = calculate_dlp_statistics(events)

    assert result["total_scans"] == 2
    assert result["detected_scans"] == 0
    assert result["clean_scans"] == 2
    assert result["categories"] == {}
    assert result["risk_levels"] == {}
