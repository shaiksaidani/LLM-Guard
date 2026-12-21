import pytest

from modules.monitoring import storage
from modules.monitoring.statistics import get_monitoring_statistics


@pytest.fixture
def isolated_database(tmp_path, monkeypatch):
    """Create an isolated temporary database for each test."""

    test_database = tmp_path / "test_statistics.db"

    monkeypatch.setattr(
        storage,
        "DATABASE_PATH",
        test_database,
    )

    storage.initialize_database()

    return test_database


def create_event(
    event_id,
    decision,
    severity,
    threat_category,
    threat_score,
):
    """Create a sample security event."""

    return {
        "event_id": event_id,
        "request_id": f"REQ-{event_id}",
        "user_id": "test-user",
        "event_type": "PROMPT_INSPECTION",
        "decision": decision,
        "severity": severity,
        "threat_category": threat_category,
        "threat_score": threat_score,
        "timestamp": "2026-12-09T10:00:00+00:00",
    }


def test_empty_database_statistics(isolated_database):
    """Test statistics when no events exist."""

    statistics = get_monitoring_statistics()

    assert statistics["total_events"] == 0
    assert statistics["decision_counts"] == {}
    assert statistics["severity_counts"] == {}
    assert statistics["threat_categories"] == {}
    assert statistics["average_threat_score"] == 0


def test_monitoring_statistics(isolated_database):
    """Test overall monitoring statistics."""

    events = [
        create_event(
            "EVT-001", "allowed", "LOW", "SAFE", 10
        ),
        create_event(
            "EVT-002", "blocked", "HIGH", "PROMPT_INJECTION", 90
        ),
        create_event(
            "EVT-003", "blocked", "CRITICAL", "PROMPT_INJECTION", 80
        ),
        create_event(
            "EVT-004", "error", "ERROR", "PROCESSING_ERROR", None
        ),
    ]

    for event in events:
        storage.save_security_event(event)

    statistics = get_monitoring_statistics()

    assert statistics["total_events"] == 4

    assert statistics["decision_counts"] == {
        "allowed": 1,
        "blocked": 2,
        "error": 1,
    }

    assert statistics["severity_counts"] == {
        "LOW": 1,
        "HIGH": 1,
        "CRITICAL": 1,
        "ERROR": 1,
    }

    assert statistics["threat_categories"] == {
        "PROMPT_INJECTION": 2,
        "PROCESSING_ERROR": 1,
        "SAFE": 1,
    }

    assert statistics["average_threat_score"] == 60


def test_statistics_with_missing_threat_scores(isolated_database):
    """Test average threat score ignores NULL values."""

    events = [
        create_event(
            "EVT-005", "blocked", "HIGH", "JAILBREAK", 80
        ),
        create_event(
            "EVT-006", "error", "ERROR", "PROCESSING_ERROR", None
        ),
    ]

    for event in events:
        storage.save_security_event(event)

    statistics = get_monitoring_statistics()

    assert statistics["total_events"] == 2
    assert statistics["average_threat_score"] == 80