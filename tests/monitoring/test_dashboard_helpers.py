
from modules.monitoring.dashboard.dashboard_helpers import (
    get_dlp_statistics,
)


def test_get_dlp_statistics_counts_scans_and_detections():

    events = [
        {
            "module": "DLP",
            "dlp_sensitive_data_detected": True,
            "dlp_categories": ["EMAIL", "API_KEY"],
            "dlp_risk_level": "CRITICAL",
        },
        {
            "module": "DLP",
            "dlp_sensitive_data_detected": False,
            "dlp_categories": [],
            "dlp_risk_level": "LOW",
        },
        {
            "module": "THREAT_DETECTION",
            "dlp_sensitive_data_detected": True,
            "dlp_categories": ["AADHAAR"],
            "dlp_risk_level": "HIGH",
        },
    ]

    result = get_dlp_statistics(events)

    assert result["total_scans"] == 2
    assert result["scans_with_sensitive_data"] == 1
    assert result["category_counts"] == {
        "EMAIL": 1,
        "API_KEY": 1,
    }
    assert result["risk_level_counts"] == {
        "CRITICAL": 1,
        "LOW": 1,
    }


def test_get_dlp_statistics_handles_missing_metadata():

    events = [
        {"module": "DLP"},
        {"module": "DLP", "dlp_categories": None},
        {"module": "DLP", "dlp_risk_level": "UNKNOWN"},
        {"module": "THREAT_DETECTION"},
    ]

    result = get_dlp_statistics(events)

    assert result["total_scans"] == 3
    assert result["scans_with_sensitive_data"] == 0
    assert result["category_counts"] == {}
    assert result["risk_level_counts"] == {}


def test_get_dlp_statistics_handles_empty_events():

    result = get_dlp_statistics([])

    assert result == {
        "total_scans": 0,
        "scans_with_sensitive_data": 0,
        "category_counts": {},
        "risk_level_counts": {},
    }
