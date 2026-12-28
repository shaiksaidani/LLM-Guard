
import logging
import uuid
from datetime import datetime, timezone


# Configure the monitoring logger
security_logger = logging.getLogger("LLM_Guard_Monitoring")
security_logger.setLevel(logging.INFO)

formatter = logging.Formatter(
    "%(asctime)s - %(levelname)s - %(message)s"
)

# Prevent duplicate console handlers
if not security_logger.handlers:
    console_handler = logging.StreamHandler()
    console_handler.setFormatter(formatter)
    security_logger.addHandler(console_handler)

security_logger.propagate = False


def log_security_event(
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
    dlp_risk_level=None
):
    """
    Record security event metadata without storing
    raw prompts, LLM responses, or sensitive values.

    DLP metadata is optional to preserve compatibility
    with existing monitoring integrations.
    """

    # Validate required fields
    if not isinstance(request_id, str) or not request_id.strip():
        raise ValueError("request_id must be a non-empty string")

    if not isinstance(user_id, str) or not user_id.strip():
        raise ValueError("user_id must be a non-empty string")

    if not isinstance(event_type, str) or not event_type.strip():
        raise ValueError("event_type must be a non-empty string")

    # Validate decision
    valid_decisions = {"allowed", "blocked", "error"}

    if not isinstance(decision, str) or decision.lower() not in valid_decisions:
        raise ValueError("Invalid security decision")

    decision = decision.lower()

    # Validate severity
    valid_severities = {
        "LOW", "INFO", "MEDIUM", "WARNING",
        "HIGH", "ERROR", "CRITICAL"
    }

    if not isinstance(severity, str) or severity.upper() not in valid_severities:
        raise ValueError("Invalid severity level")

    severity = severity.upper()

    # Validate threat category
    if threat_category is not None and not isinstance(threat_category, str):
        raise ValueError("Threat category must be a string")

    # Validate threat score
    if threat_score is not None:
        if isinstance(threat_score, bool) or not isinstance(threat_score, int):
            raise ValueError("Threat score must be an integer")

        if not 0 <= threat_score <= 100:
            raise ValueError("Threat score must be between 0 and 100")

    # Validate module
    if module is not None:
        if not isinstance(module, str) or not module.strip():
            raise ValueError("Module must be a non-empty string")

        if len(module) > 64:
            raise ValueError("Module name is too long")

        module = module.strip().upper()

    # Validate DLP detection flag
    if dlp_sensitive_data_detected is not None:
        if not isinstance(dlp_sensitive_data_detected, bool):
            raise ValueError(
                "DLP sensitive-data flag must be a boolean"
            )

    # Validate DLP detection count
    if dlp_detection_count is not None:
        if (
            isinstance(dlp_detection_count, bool)
            or not isinstance(dlp_detection_count, int)
            or dlp_detection_count < 0
        ):
            raise ValueError(
                "DLP detection count must be a non-negative integer"
            )

    # Validate DLP categories using known category identifiers.
    valid_dlp_categories = {
        "EMAIL",
        "PHONE_IN",
        "PHONE_INTL",
        "IPV4",
        "API_KEY",
        "AADHAAR",
        "CARD",
        "PASSWORD_KV"
    }

    if dlp_categories is not None:
        if not isinstance(dlp_categories, (list, tuple)):
            raise ValueError("DLP categories must be a list or tuple")

        normalized_categories = []

        for category in dlp_categories:
            if (
                not isinstance(category, str)
                or category.strip().upper() not in valid_dlp_categories
            ):
                raise ValueError("Invalid DLP category")

            normalized_categories.append(category.strip().upper())

        # Remove duplicate category names
        dlp_categories = sorted(set(normalized_categories))

    # Validate DLP risk level
    valid_dlp_risk_levels = {
        "LOW", "MEDIUM", "HIGH", "CRITICAL"
    }

    if dlp_risk_level is not None:
        if (
            not isinstance(dlp_risk_level, str)
            or dlp_risk_level.upper() not in valid_dlp_risk_levels
        ):
            raise ValueError("Invalid DLP risk level")

        dlp_risk_level = dlp_risk_level.upper()

    # Create security event
    event = {
        "event_id": str(uuid.uuid4()),
        "request_id": request_id,
        "user_id": user_id,
        "event_type": event_type,
        "decision": decision,
        "severity": severity,
        "threat_category": threat_category,
        "threat_score": threat_score,
        "timestamp": datetime.now(timezone.utc).isoformat(),

        # Optional module and DLP metadata
        "module": module,
        "dlp_sensitive_data_detected": dlp_sensitive_data_detected,
        "dlp_detection_count": dlp_detection_count,
        "dlp_categories": dlp_categories,
        "dlp_risk_level": dlp_risk_level
    }

    # Map security severity to Python logging levels
    severity_levels = {
        "LOW": logging.INFO,
        "INFO": logging.INFO,
        "MEDIUM": logging.WARNING,
        "WARNING": logging.WARNING,
        "HIGH": logging.ERROR,
        "ERROR": logging.ERROR,
        "CRITICAL": logging.CRITICAL
    }

    log_level = severity_levels[severity]

    security_logger.log(
        log_level,
        "Security event recorded: %s",
        event
    )

    return event
