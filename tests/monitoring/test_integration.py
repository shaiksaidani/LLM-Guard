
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

# --------------------------------------------------
# DLP Monitoring Integration Tests
# --------------------------------------------------

def test_record_dlp_detection_event(isolated_database):
    """Verify that DLP detection metadata is persisted."""

    event_id = record_monitoring_event(
        request_id="REQ-DLP-001",
        user_id="test-user",
        event_type="DLP_PROMPT_SCAN",
        decision="allowed",
        severity="HIGH",
        module="DLP",
        dlp_sensitive_data_detected=True,
        dlp_detection_count=2,
        dlp_categories=["EMAIL", "API_KEY"],
        dlp_risk_level="CRITICAL",
    )

    events = get_security_events(limit=10)

    assert len(events) == 1

    event = events[0]

    assert event["event_id"] == event_id
    assert event["module"] == "DLP"
    assert event["dlp_sensitive_data_detected"] is True
    assert event["dlp_detection_count"] == 2
    assert event["dlp_categories"] == ["API_KEY", "EMAIL"]
    assert event["dlp_risk_level"] == "CRITICAL"


def test_record_dlp_scan_without_sensitive_data(isolated_database):
    """Verify that clean DLP scans can be recorded."""

    event_id = record_monitoring_event(
        request_id="REQ-DLP-002",
        user_id="test-user",
        event_type="DLP_RESPONSE_SCAN",
        decision="allowed",
        module="DLP",
        dlp_sensitive_data_detected=False,
        dlp_detection_count=0,
        dlp_categories=[],
        dlp_risk_level="LOW",
    )

    events = get_security_events(limit=10)

    assert len(events) == 1
    assert events[0]["event_id"] == event_id
    assert events[0]["dlp_sensitive_data_detected"] is False
    assert events[0]["dlp_detection_count"] == 0
    assert events[0]["dlp_categories"] == []
    assert events[0]["dlp_risk_level"] == "LOW"


def test_dlp_metadata_is_optional(isolated_database):
    """Verify that ordinary events work without DLP metadata."""

    record_monitoring_event(
        request_id="REQ-DLP-003",
        user_id="test-user",
        event_type="PROMPT_INSPECTION",
        decision="allowed",
    )

    event = get_security_events(limit=10)[0]

    assert event["module"] is None
    assert event["dlp_sensitive_data_detected"] is None
    assert event["dlp_detection_count"] is None
    assert event["dlp_categories"] is None
    assert event["dlp_risk_level"] is None


@pytest.mark.parametrize(
    "metadata",
    [
        {"dlp_sensitive_data_detected": "yes"},
        {"dlp_detection_count": -1},
        {"dlp_detection_count": True},
        {"dlp_categories": "EMAIL"},
        {"dlp_categories": ["INVALID_CATEGORY"]},
        {"dlp_risk_level": "UNKNOWN"},
    ],
)
def test_invalid_dlp_metadata_rejected(isolated_database, metadata):
    """Verify that invalid DLP metadata is rejected."""

    with pytest.raises(ValueError):
        record_monitoring_event(
            request_id="REQ-DLP-INVALID",
            user_id="test-user",
            event_type="DLP_PROMPT_SCAN",
            decision="allowed",
            **metadata,
        )

    assert get_security_events(limit=10) == []


def test_raw_sensitive_value_rejected_as_dlp_category(isolated_database):
    """Verify that sensitive values cannot be stored as category names."""

    with pytest.raises(ValueError):
        record_monitoring_event(
            request_id="REQ-DLP-004",
            user_id="test-user",
            event_type="DLP_PROMPT_SCAN",
            decision="allowed",
            module="DLP",
            dlp_categories=["user@example.com"],
        )

    assert get_security_events(limit=10) == []
