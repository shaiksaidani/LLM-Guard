
import pytest
import sqlite3

from modules.monitoring import storage


@pytest.fixture
def test_database(tmp_path, monkeypatch):
    """Use a temporary database instead of the project database."""

    database_file = tmp_path / "test_monitoring.db"

    monkeypatch.setattr(
        storage,
        "DATABASE_PATH",
        database_file
    )

    storage.initialize_database()

    return database_file


def sample_event():
    """Return a sample security event."""

    return {
        "event_id": "EVENT-TEST-001",
        "request_id": "REQ-TEST-001",
        "user_id": "test-user",
        "event_type": "PROMPT_INSPECTION",
        "decision": "blocked",
        "severity": "HIGH",
        "threat_category": "PROMPT_INJECTION",
        "threat_score": 85,
        "timestamp": "2026-12-07T10:00:00+00:00"
    }


# --------------------------------------------------
# Existing Storage Tests
# --------------------------------------------------

def test_database_initialization(test_database):
    assert test_database.exists()


def test_save_security_event(test_database):
    event = sample_event()

    result = storage.save_security_event(event)

    assert result == event["event_id"]


def test_retrieve_saved_event(test_database):
    event = sample_event()

    storage.save_security_event(event)

    events = storage.get_security_events()

    assert len(events) == 1
    assert events[0]["event_id"] == event["event_id"]
    assert events[0]["request_id"] == event["request_id"]
    assert events[0]["decision"] == event["decision"]


def test_retrieve_events_from_empty_database(test_database):
    events = storage.get_security_events()

    assert events == []


def test_save_non_dictionary_event(test_database):
    with pytest.raises(ValueError):
        storage.save_security_event("invalid event")


@pytest.mark.parametrize(
    "field",
    [
        "event_id",
        "request_id",
        "user_id",
        "event_type",
        "decision",
        "severity",
        "timestamp"
    ]
)
def test_missing_required_field(test_database, field):
    event = sample_event()
    del event[field]

    with pytest.raises(ValueError):
        storage.save_security_event(event)


@pytest.mark.parametrize(
    "limit",
    [0, -1, True, "10", None]
)
def test_invalid_retrieval_limit(test_database, limit):
    with pytest.raises(ValueError):
        storage.get_security_events(limit=limit)


# --------------------------------------------------
# Security Event Lookup Tests
# --------------------------------------------------

def test_retrieve_event_by_id(test_database):
    event = sample_event()

    storage.save_security_event(event)

    result = storage.get_security_event_by_id(
        event["event_id"]
    )

    assert result is not None
    assert result["event_id"] == event["event_id"]
    assert result["request_id"] == event["request_id"]
    assert result["user_id"] == event["user_id"]
    assert result["decision"] == event["decision"]
    assert result["severity"] == event["severity"]


def test_retrieve_nonexistent_event_by_id(test_database):
    result = storage.get_security_event_by_id(
        "INVALID-EVENT-ID"
    )

    assert result is None


@pytest.mark.parametrize(
    "event_id",
    ["", "   ", None, 123]
)
def test_invalid_event_id(test_database, event_id):
    with pytest.raises(ValueError):
        storage.get_security_event_by_id(event_id)


def test_event_lookup_does_not_modify_database(test_database):
    event = sample_event()

    storage.save_security_event(event)

    storage.get_security_event_by_id(event["event_id"])

    events = storage.get_security_events()

    assert len(events) == 1
    assert events[0]["event_id"] == event["event_id"]


# --------------------------------------------------
# Day 12 - Storage Security Tests
# --------------------------------------------------

def test_duplicate_event_id(test_database):
    """Duplicate event IDs should not create duplicate records."""

    event = sample_event()

    storage.save_security_event(event)

    with pytest.raises(sqlite3.IntegrityError):
        storage.save_security_event(event)

    events = storage.get_security_events()

    assert len(events) == 1
    assert events[0]["event_id"] == event["event_id"]


@pytest.mark.parametrize(
    "field",
    [
        "event_id",
        "request_id",
        "user_id",
        "event_type",
        "decision",
        "severity",
        "timestamp"
    ]
)
def test_empty_required_fields(test_database, field):
    """Empty required fields should be rejected."""

    event = sample_event()
    event[field] = "   "

    with pytest.raises(ValueError):
        storage.save_security_event(event)
@pytest.mark.parametrize(
    "threat_score",
    [-1, 101, True, False, "85", 85.5]
)
def test_invalid_threat_score(test_database, threat_score):
    event = sample_event()
    event["threat_score"] = threat_score

    with pytest.raises(ValueError):
        storage.save_security_event(event)


@pytest.mark.parametrize("threat_score", [0, 50, 100, None])
def test_valid_threat_score(test_database, threat_score):
    event = sample_event()
    event["threat_score"] = threat_score

    saved_id = storage.save_security_event(event)

    assert saved_id == event["event_id"]