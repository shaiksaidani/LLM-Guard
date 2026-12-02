
from modules.threat_detection.detector import ThreatDetector
from modules.dlp import DLP, MaskingMode


# Reuse detector instances.
threat_detector = ThreatDetector()
dlp_engine = DLP()



def inspect_prompt(prompt, user_id):
    """
    Inspect incoming prompts using AI threat detection
    and DLP sensitive-data scanning.
    """

    try:
        # Step 1: Detect jailbreaks and prompt injections.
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

        # Step 2: Scan and mask sensitive information.
        dlp_result = dlp_engine.scan_prompt(
            prompt,
            mode=MaskingMode.FULL
        )

        # Step 3: Block if DLP scanning fails.
        if not dlp_result.success:
            return {
                "allowed": False,
                "content": "",
                "reason": "DLP prompt inspection failed."
            }

        # Step 4: Return sanitized prompt.
        return {
            "allowed": True,
            "content": dlp_result.sanitized_prompt,
            "reason": None,
            "dlp_report": {
                "sensitive_data_detected": (
                    dlp_result.sensitive_data_detected
                ),
                "detection_count": dlp_result.detection_count,
                "risk_level": dlp_result.risk_level
            }
        }

    except Exception:
        return {
            "allowed": False,
            "content": "",
            "reason": "Prompt security inspection failed."
        }


def inspect_response(response, user_id):
    """
    Inspect outgoing LLM responses using DLP.
    Sensitive information is masked before returning.
    """

    try:
        result = dlp_engine.scan_response(
            response,
            mode=MaskingMode.FULL
        )

        # Block the response if DLP scanning fails.
        if not result.success:
            return {
                "allowed": False,
                "content": "",
                "reason": "DLP response inspection failed."
            }

        return {
            "allowed": True,
            "content": result.sanitized_response,
            "reason": None,
            "dlp_report": {
                "sensitive_data_detected": (
                    result.sensitive_data_detected
                ),
                "detection_count": result.detection_count,
                "categories": result.categories,
                "risk_level": result.risk_level
            }
        }

    except Exception:
        return {
            "allowed": False,
            "content": "",
            "reason": "DLP response inspection failed."
        }

