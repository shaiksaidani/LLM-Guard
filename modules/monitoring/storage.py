
import json
import sqlite3
from pathlib import Path


# Database file location
DATABASE_PATH = (
    Path(__file__).resolve().parents[2]
    / "llm_guard_monitoring.db"
)

VALID_DLP_CATEGORIES = {
    "EMAIL",
    "PHONE_IN",
    "PHONE_INTL",
    "IPV4",
    "API_KEY",
    "AADHAAR",
    "CARD",
    "PASSWORD_KV"
}

VALID_DLP_RISK_LEVELS = {
    "LOW",
    "MEDIUM",
    "HIGH",
    "CRITICAL"
}


def initialize_database():
    """
    Create the monitoring database and security_events table.

    Apply additive schema migrations when optional columns
    are missing. Existing records are preserved.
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

        # Add optional metadata columns to existing databases.
        cursor.execute("PRAGMA table_info(security_events)")
        existing_columns = {
            column[1] for column in cursor.fetchall()
        }

        migrations = {
            "module": "TEXT",
            "dlp_sensitive_data_detected": "INTEGER",
            "dlp_detection_count": "INTEGER",
            "dlp_categories": "TEXT",
            "dlp_risk_level": "TEXT"
        }

        for column_name, column_type in migrations.items():
            if column_name not in existing_columns:
                cursor.execute(
                    f"ALTER TABLE security_events "
                    f"ADD COLUMN {column_name} {column_type}"
                )

        connection.commit()

    finally:
        connection.close()


def _validate_dlp_metadata(event):
    """Validate optional DLP metadata before database insertion."""

    module = event.get("module")

    if module is not None:
        if not isinstance(module, str) or not module.strip():
            raise ValueError("Module must be a non-empty string")

    detected = event.get("dlp_sensitive_data_detected")

    if detected is not None and not isinstance(detected, bool):
        raise ValueError("DLP detection flag must be a boolean")

    detection_count = event.get("dlp_detection_count")

    if detection_count is not None:
        if (
            isinstance(detection_count, bool)
            or not isinstance(detection_count, int)
            or detection_count < 0
        ):
            raise ValueError(
                "DLP detection count must be a non-negative integer"
            )

    categories = event.get("dlp_categories")

    if categories is not None:
        if not isinstance(categories, (list, tuple)):
            raise ValueError("DLP categories must be a list or tuple")

        for category in categories:
            if (
                not isinstance(category, str)
                or category.strip().upper() not in VALID_DLP_CATEGORIES
            ):
                raise ValueError("Invalid DLP category")

    risk_level = event.get("dlp_risk_level")

    if risk_level is not None:
        if (
            not isinstance(risk_level, str)
            or risk_level.upper() not in VALID_DLP_RISK_LEVELS
        ):
            raise ValueError("Invalid DLP risk level")


def _convert_event_for_storage(event):
    """Convert optional metadata into SQLite-compatible values."""

    categories = event.get("dlp_categories")

    return (
        event.get("module"),
        (
            int(event["dlp_sensitive_data_detected"])
            if event.get("dlp_sensitive_data_detected") is not None
            else None
        ),
        event.get("dlp_detection_count"),
        (
            json.dumps(sorted({
                category.strip().upper()
                for category in categories
            }))
            if categories is not None
            else None
        ),
        (
            event["dlp_risk_level"].upper()
            if event.get("dlp_risk_level") is not None
            else None
        )
    )


def _convert_event_from_database(event):
    """Convert database values into Python event metadata."""

    result = dict(event)

    detected = result.get("dlp_sensitive_data_detected")

    if detected is not None:
        result["dlp_sensitive_data_detected"] = bool(detected)

    categories = result.get("dlp_categories")

    if categories is not None:
        result["dlp_categories"] = json.loads(categories)

    return result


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

    # Validate optional DLP metadata
    _validate_dlp_metadata(event)

    dlp_metadata = _convert_event_for_storage(event)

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
                timestamp,
                module,
                dlp_sensitive_data_detected,
                dlp_detection_count,
                dlp_categories,
                dlp_risk_level
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            event["event_id"],
            event["request_id"],
            event["user_id"],
            event["event_type"],
            event["decision"],
            event["severity"],
            event.get("threat_category"),
            threat_score,
            event["timestamp"],
            *dlp_metadata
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

        return [
            _convert_event_from_database(event)
            for event in events
        ]

    finally:
        connection.close()


def get_security_event_by_id(event_id):
    """
    Retrieve one security event using its unique event ID.
    Returns the event as a dictionary or None if not found.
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

        return (
            _convert_event_from_database(event)
            if event is not None
            else None
        )

    finally:
        connection.close()
