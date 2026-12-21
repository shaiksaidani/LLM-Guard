
import sqlite3
from pathlib import Path


# Database file location
DATABASE_PATH = (
    Path(__file__).resolve().parents[2]
    / "llm_guard_monitoring.db"
)


def initialize_database():
    """
    Create the monitoring database and security_events table
    if they do not already exist.
    """

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        cursor = connection.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS security_events (
                event_id TEXT PRIMARY KEY,
                request_id TEXT NOT NULL,
                user_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                decision TEXT NOT NULL,
                severity TEXT NOT NULL,
                threat_category TEXT,
                threat_score INTEGER,
                timestamp TEXT NOT NULL
            )
        """)

        connection.commit()

    finally:
        connection.close()


def save_security_event(event):
    """
    Validate and save a security event to the database.
    Returns the event ID after successful insertion.
    """

    required_fields = [
        "event_id",
        "request_id",
        "user_id",
        "event_type",
        "decision",
        "severity",
        "timestamp"
    ]

    # Validate event type
    if not isinstance(event, dict):
        raise ValueError("Event must be a dictionary")

    # Validate required fields
    for field in required_fields:

        if field not in event or event[field] is None:
            raise ValueError(f"Missing required field: {field}")

        if not isinstance(event[field], str) or not event[field].strip():
            raise ValueError(f"Invalid required field: {field}")

    # Validate threat score
    threat_score = event.get("threat_score")

    if threat_score is not None:

        if isinstance(threat_score, bool) or not isinstance(threat_score, int):
            raise ValueError("Threat score must be an integer")

        if not 0 <= threat_score <= 100:
            raise ValueError("Threat score must be between 0 and 100")

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        cursor = connection.cursor()

        cursor.execute("""
            INSERT INTO security_events (
                event_id,
                request_id,
                user_id,
                event_type,
                decision,
                severity,
                threat_category,
                threat_score,
                timestamp
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            event["event_id"],
            event["request_id"],
            event["user_id"],
            event["event_type"],
            event["decision"],
            event["severity"],
            event.get("threat_category"),
            threat_score,
            event["timestamp"]
        ))

        connection.commit()

        return event["event_id"]

    finally:
        connection.close()


def get_security_events(limit=100):
    """
    Retrieve security events from the database.
    Events are returned in descending timestamp order.
    """

    # Validate retrieval limit
    if (
        isinstance(limit, bool)
        or not isinstance(limit, int)
        or limit <= 0
    ):
        raise ValueError("Limit must be a positive integer")

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        connection.row_factory = sqlite3.Row
        cursor = connection.cursor()

        cursor.execute("""
            SELECT *
            FROM security_events
            ORDER BY timestamp DESC
            LIMIT ?
        """, (limit,))

        events = cursor.fetchall()

        return [dict(event) for event in events]

    finally:
        connection.close()


def get_security_event_by_id(event_id):
    """
    Retrieve one security event using its unique event ID.
    Returns the event as a dictionary or None if not found.
    """

    # Validate event ID
    if not isinstance(event_id, str) or not event_id.strip():
        raise ValueError("event_id must be a non-empty string")

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        connection.row_factory = sqlite3.Row
        cursor = connection.cursor()

        cursor.execute("""
            SELECT *
            FROM security_events
            WHERE event_id = ?
        """, (event_id.strip(),))

        event = cursor.fetchone()

        return dict(event) if event is not None else None

    finally:
        connection.close()
