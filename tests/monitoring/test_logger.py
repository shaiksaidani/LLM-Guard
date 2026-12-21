
import uuid
from datetime import datetime

import pytest

from modules.monitoring.logger import log_security_event


def test_log_security_event_success():
    event = log_security_event(
        request_id="REQ-TEST-001",
        user_id="test-user",
        event_type="PROMPT_INSPECTION",
        decision="blocked",
        severity="HIGH",
        threat_category="PROMPT_INJECTION",
        threat_score=85
    )

    assert event["request_id"] == "REQ-TEST-001"
    assert event["user_id"] == "test-user"
    assert event["decision"] == "blocked"
    assert event["severity"] == "HIGH"
    assert event["threat_category"] == "PROMPT_INJECTION"
    assert event["threat_score"] == 85


def test_event_id_is_valid_uuid():
    event = log_security_event(
        "REQ-TEST-002",
        "test-user",
        "PROMPT_INSPECTION",
        "allowed"
    )

    uuid.UUID(event["event_id"])


def test_timestamp_is_timezone_aware():
    event = log_security_event(
        "REQ-TEST-003",
        "test-user",
        "PROMPT_INSPECTION",
        "allowed"
    )

    timestamp = datetime.fromisoformat(event["timestamp"])

    assert timestamp.tzinfo is not None


def test_decision_is_normalized():
    event = log_security_event(
        "REQ-TEST-004",
        "test-user",
        "PROMPT_INSPECTION",
        "BLOCKED"
    )

    assert event["decision"] == "blocked"


def test_severity_is_normalized():
    event = log_security_event(
        "REQ-TEST-005",
        "test-user",
        "PROMPT_INSPECTION",
        "allowed",
        severity="critical"
    )

    assert event["severity"] == "CRITICAL"


@pytest.mark.parametrize(
    "field,value",
    [
        ("request_id", ""),
        ("request_id", None),
        ("user_id", ""),
        ("user_id", None),
        ("event_type", ""),
        ("event_type", None),
    ]
)
def test_required_fields_validation(field, value):
    data = {
        "request_id": "REQ-TEST-006",
        "user_id": "test-user",
        "event_type": "PROMPT_INSPECTION",
        "decision": "allowed"
    }

    data[field] = value

    with pytest.raises(ValueError):
        log_security_event(**data)


@pytest.mark.parametrize(
    "decision",
    ["invalid", "", None]
)
def test_invalid_decision_rejected(decision):
    with pytest.raises(ValueError):
        log_security_event(
            "REQ-TEST-007",
            "test-user",
            "PROMPT_INSPECTION",
            decision
        )


@pytest.mark.parametrize(
    "severity",
    ["INVALID", "", None]
)
def test_invalid_severity_rejected(severity):
    with pytest.raises(ValueError):
        log_security_event(
            "REQ-TEST-008",
            "test-user",
            "PROMPT_INSPECTION",
            "allowed",
            severity=severity
        )


@pytest.mark.parametrize(
    "score",
    [-1, 101, "85", True]
)
def test_invalid_threat_score_rejected(score):
    with pytest.raises(ValueError):
        log_security_event(
            "REQ-TEST-009",
            "test-user",
            "PROMPT_INSPECTION",
            "blocked",
            threat_score=score
        )


def test_invalid_threat_category_rejected():
    with pytest.raises(ValueError):
        log_security_event(
            "REQ-TEST-010",
            "test-user",
            "PROMPT_INSPECTION",
            "blocked",
            threat_category=123
        )
