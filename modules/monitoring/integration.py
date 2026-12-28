
"""
Integration between the monitoring logger and SQLite storage.

Records security-event and DLP metadata without storing
raw prompts, LLM responses, or sensitive detection values.
"""

from modules.monitoring.logger import log_security_event
from modules.monitoring.storage import (
    initialize_database,
    save_security_event,
)


def record_monitoring_event(
    request_id,
    user_id,
    event_type,
    decision,
    severity="INFO",
    threat_category=None,
    threat_score=None,
    module=None,
    dlp_sensitive_data_detected=None,
    dlp_detection_count=None,
    dlp_categories=None,
    dlp_risk_level=None,
):
    """
    Create and persist a security monitoring event.

    Optional DLP metadata contains category names and
    detection summaries only, never sensitive values.

    Returns:
        The ID of the saved event.
    """

    event = log_security_event(
        request_id=request_id,
        user_id=user_id,
        event_type=event_type,
        decision=decision,
        severity=severity,
        threat_category=threat_category,
        threat_score=threat_score,
        module=module,
        dlp_sensitive_data_detected=dlp_sensitive_data_detected,
        dlp_detection_count=dlp_detection_count,
        dlp_categories=dlp_categories,
        dlp_risk_level=dlp_risk_level,
    )

    initialize_database()

    return save_security_event(event)


def record_request_result(request_id, user_id, status):
    """
    Convert a request-processing status into a monitoring event.

    Supported statuses: success, blocked, error.
    Status matching is case-insensitive and ignores surrounding spaces.

    Does not accept or store prompt/response content.
    """

    status_mapping = {
        "success": {
            "event_type": "REQUEST_COMPLETED",
            "decision": "allowed",
            "severity": "INFO",
            "threat_category": "SAFE",
            "threat_score": 0,
        },
        "blocked": {
            "event_type": "REQUEST_BLOCKED",
            "decision": "blocked",
            "severity": "HIGH",
            "threat_category": "SECURITY_BLOCK",
            "threat_score": None,
        },
        "error": {
            "event_type": "REQUEST_ERROR",
            "decision": "error",
            "severity": "ERROR",
            "threat_category": "PROCESSING_ERROR",
            "threat_score": None,
        },
    }

    if not isinstance(status, str):
        raise ValueError(
            "Status must be success, blocked, or error"
        )

    normalized_status = status.strip().lower()

    if normalized_status not in status_mapping:
        raise ValueError(
            "Status must be success, blocked, or error"
        )

    event_details = status_mapping[normalized_status]

    return record_monitoring_event(
        request_id=request_id,
        user_id=user_id,
        **event_details,
    )
