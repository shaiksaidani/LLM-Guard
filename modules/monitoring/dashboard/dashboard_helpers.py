
def load_dashboard_events(initialize_database, get_security_events):
    """
    Initialize the monitoring database and retrieve security events.
    """
    initialize_database()
    return get_security_events(limit=1000)


def get_dlp_statistics(events):
    """
    Calculate DLP statistics using security-event metadata.
    Only events belonging to the DLP module are counted.
    """

    dlp_events = [
        event
        for event in events
        if str(event.get("module") or "").strip().upper() == "DLP"
    ]

    total_scans = len(dlp_events)

    scans_with_sensitive_data = sum(
        event.get("dlp_sensitive_data_detected") is True
        for event in dlp_events
    )

    category_counts = {}
    risk_level_counts = {}

    valid_risk_levels = {
        "LOW",
        "MEDIUM",
        "HIGH",
        "CRITICAL",
    }

    for event in dlp_events:

        categories = event.get("dlp_categories") or []

        if isinstance(categories, (list, tuple)):

            for category in categories:

                if isinstance(category, str) and category.strip():

                    category = category.strip().upper()

                    category_counts[category] = (
                        category_counts.get(category, 0) + 1
                    )

        risk_level = event.get("dlp_risk_level")

        if isinstance(risk_level, str):

            risk_level = risk_level.strip().upper()

            if risk_level in valid_risk_levels:

                risk_level_counts[risk_level] = (
                    risk_level_counts.get(risk_level, 0) + 1
                )

    return {
        "total_scans": total_scans,
        "scans_with_sensitive_data": scans_with_sensitive_data,
        "category_counts": category_counts,
        "risk_level_counts": risk_level_counts,
    }


def calculate_dlp_statistics(events):
    """
    Dashboard-compatible DLP statistics.
    """

    statistics = get_dlp_statistics(events)

    total_scans = statistics["total_scans"]
    detected_scans = statistics["scans_with_sensitive_data"]

    return {
        "total_scans": total_scans,
        "detected_scans": detected_scans,
        "clean_scans": total_scans - detected_scans,
        "categories": statistics["category_counts"],
        "risk_levels": statistics["risk_level_counts"],
    }
