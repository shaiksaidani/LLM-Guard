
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
    Save a security event dictionary into SQLite.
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

    if not isinstance(event, dict):
        raise ValueError("Event must be a dictionary")

    for field in required_fields:
        if field not in event or event[field] is None:
            raise ValueError(f"Missing required field: {field}")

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
            event.get("threat_score"),
            event["timestamp"]
        ))

        connection.commit()

        return event["event_id"]

    finally:
        connection.close()


def get_security_events(limit=100):
    """
    Retrieve the latest security events from SQLite.
    """

    if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
        raise ValueError("limit must be a positive integer")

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

        events = [dict(row) for row in cursor.fetchall()]

        return events

    finally:
        connection.close()


def get_security_event_by_id(event_id):
    """
    Retrieve one security event using its event ID.
    """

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
