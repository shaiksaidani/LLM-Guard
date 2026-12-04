"""
Security hooks for the LLM-Guard Reverse Proxy.
Integrates Week 1 DLP, Week 2 Firewall Rules Engine, and AI Jailbreak Detection,
while preserving compatibility with existing ThreatDetector hooks.
"""

from types import SimpleNamespace

from backend.security_pipeline import security_pipeline
from modules.dlp import DLP, MaskingMode

try:
    from modules.threat_detection.detector import ThreatDetector
    threat_detector = ThreatDetector()
except Exception:
    class _FallbackThreatDetector:
        def detect(self, prompt: str):
            return SimpleNamespace(is_threat=False)

    threat_detector = _FallbackThreatDetector()

dlp_engine = DLP()


def inspect_prompt(prompt, user_id):
    """
    Inspect incoming prompts using the Week 2 pipeline:
      1. DLP sensitive-data scanning & masking
      2. Firewall Rules Engine
      3. AI-based Jailbreak Detection
    """
    try:
        analysis = security_pipeline.analyze_prompt(
            prompt=prompt,
            user_id=user_id,
            record_event=True,
        )

        if not analysis["allowed"]:
            return {
                "allowed": False,
                "content": analysis["sanitized_prompt"],
                "reason": analysis["detection_reason"],
                "security_metadata": analysis,
            }

        return {
            "allowed": True,
            "content": analysis["sanitized_prompt"],
            "reason": None,
            "dlp_report": analysis["dlp_report"],
            "security_metadata": analysis,
        }

    except Exception:
        return {
            "allowed": False,
            "content": "",
            "reason": "Prompt security inspection failed.",
        }


def inspect_response(response, user_id):
    """
    Inspect outgoing LLM responses using DLP.
    Sensitive information is masked before returning.
    """
    try:
        result = dlp_engine.scan_response(
            response,
            mode=MaskingMode.FULL,
        )

        # Block the response if DLP scanning fails.
        if not result.success:
            return {
                "allowed": False,
                "content": "",
                "reason": "DLP response inspection failed.",
            }

        return {
            "allowed": True,
            "content": result.sanitized_response,
            "reason": None,
            "dlp_report": {
                "sensitive_data_detected": result.sensitive_data_detected,
                "detection_count": result.detection_count,
                "categories": result.categories,
                "risk_level": result.risk_level,
            },
        }

    except Exception:
        return {
            "allowed": False,
            "content": "",
            "reason": "DLP response inspection failed.",
        }
