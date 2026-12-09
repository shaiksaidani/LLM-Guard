"""
Statistics and analytics for LLM-Guard monitoring.
"""

import sqlite3

from modules.monitoring import storage


def get_monitoring_statistics():
    """
    Calculate overall security monitoring statistics.
    """

    storage.initialize_database()

    connection = sqlite3.connect(storage.DATABASE_PATH)

    try:
        cursor = connection.cursor()

        # Total security events
        cursor.execute("""
            SELECT COUNT(*)
            FROM security_events
        """)

        total_events = cursor.fetchone()[0]

        # Events grouped by decision
        cursor.execute("""
            SELECT decision, COUNT(*)
            FROM security_events
            GROUP BY decision
        """)

        decision_counts = {
            decision: count
            for decision, count in cursor.fetchall()
        }

        # Events grouped by severity
        cursor.execute("""
            SELECT severity, COUNT(*)
            FROM security_events
            GROUP BY severity
        """)

        severity_counts = {
            severity: count
            for severity, count in cursor.fetchall()
        }

        # Events grouped by threat category
        cursor.execute("""
            SELECT threat_category, COUNT(*)
            FROM security_events
            WHERE threat_category IS NOT NULL
            GROUP BY threat_category
            ORDER BY COUNT(*) DESC
        """)

        threat_categories = {
            category: count
            for category, count in cursor.fetchall()
        }

        # Average threat score
        cursor.execute("""
            SELECT AVG(threat_score)
            FROM security_events
            WHERE threat_score IS NOT NULL
        """)

        average_threat_score = cursor.fetchone()[0]

        return {
            "total_events": total_events,
            "decision_counts": decision_counts,
            "severity_counts": severity_counts,
            "threat_categories": threat_categories,
            "average_threat_score": (
                round(average_threat_score, 2)
                if average_threat_score is not None
                else 0
            ),
        }

    finally:
        connection.close()