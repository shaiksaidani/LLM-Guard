
import pytest

from modules.monitoring.integration import (
    record_monitoring_event,
    record_request_result,
)
from modules.monitoring.storage import get_security_events


@pytest.fixture
def isolated_database(tmp_path, monkeypatch):
    """Use a separate temporary SQLite database for each test."""

    from modules.monitoring import storage

    test_database = tmp_path / "test_monitoring.db"

    # Redirect storage to the temporary database.
    monkeypatch.setattr(
        storage,
        "DATABASE_PATH",
        test_database,
    )

    # Create the database and its table.
    storage.initialize_database()

    return test_database


def test_record_monitoring_event(isolated_database):
    """Test creating and saving a monitoring event."""

    event_id = record_monitoring_event(
        request_id="REQ-TEST-001",
        user_id="test-user",
        event_type="PROMPT_INSPECTION",
        decision="blocked",
        severity="HIGH",
        threat_category="PROMPT_INJECTION",
        threat_score=85,
    )

    events = get_security_events(limit=10)

    assert len(events) == 1
    assert events[0]["event_id"] == event_id
    assert events[0]["request_id"] == "REQ-TEST-001"
    assert events[0]["decision"] == "blocked"
    assert events[0]["severity"] == "HIGH"
    assert events[0]["threat_category"] == "PROMPT_INJECTION"
    assert events[0]["threat_score"] == 85


@pytest.mark.parametrize(
    "status, expected_decision, expected_event_type",
    [
        ("success", "allowed", "REQUEST_COMPLETED"),
        ("blocked", "blocked", "REQUEST_BLOCKED"),
        ("error", "error", "REQUEST_ERROR"),
        ("SUCCESS", "allowed", "REQUEST_COMPLETED"),
        (" BLOCKED ", "blocked", "REQUEST_BLOCKED"),
        (" ERROR ", "error", "REQUEST_ERROR"),
    ],
)
def test_record_request_result(
    isolated_database,
    status,
    expected_decision,
    expected_event_type,
):
    """Test mapping request statuses to monitoring events."""

    event_id = record_request_result(
        request_id=f"REQ-{status.strip().upper()}-001",
        user_id="test-user",
        status=status,
    )

    events = get_security_events(limit=10)

    assert len(events) == 1
    assert events[0]["event_id"] == event_id
    assert events[0]["decision"] == expected_decision
    assert events[0]["event_type"] == expected_event_type


def test_record_request_result_rejects_invalid_status(
    isolated_database,
):
    """Test that unsupported request statuses are rejected."""

    with pytest.raises(ValueError):
        record_request_result(
            request_id="REQ-INVALID-001",
            user_id="test-user",
            status="unknown",
        )

    assert get_security_events(limit=10) == []
