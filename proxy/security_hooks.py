
from modules.threat_detection.detector import ThreatDetector


# Create one detector instance and reuse it.
threat_detector = ThreatDetector()


def inspect_prompt(prompt, user_id):
    """
    Inspect incoming prompts using Regex and DeBERTa
    threat detection.
    """

    try:
        result = threat_detector.detect(prompt)

        if result.is_threat:
            categories = [
                category.value
                for category in result.threat_categories
            ]

            reason = (
                "Threat detected: "
                + ", ".join(categories)
                + ". Threat score: "
                + str(result.threat_score)
                + ". Level: "
                + result.threat_level.value
            )

            return {
                "allowed": False,
                "content": prompt,
                "reason": reason
            }

        return {
            "allowed": True,
            "content": prompt,
            "reason": None
        }

    except Exception:
        # Fail closed if the security inspection fails.
        return {
            "allowed": False,
            "content": prompt,
            "reason": "Prompt security inspection failed."
        }


def inspect_response(response, user_id):
    """
    Security interface for outgoing response inspection.
    DLP integration will be handled separately.
    """

    return {
        "allowed": True,
        "content": response,
        "reason": None
    }

