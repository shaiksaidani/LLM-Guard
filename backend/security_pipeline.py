"""
Unified Week 2 Security Pipeline for LLM-Guard.
Orchestrates:
  1. Existing DLP Pipeline (modules.dlp)
  2. Firewall Rules Engine (backend.firewall)
  3. AI-Based Jailbreak Detection (ai-security/predict.py)
and maintains a privacy-safe in-memory security event log.
"""

from collections import deque
from datetime import datetime, timezone
import importlib.util
from pathlib import Path
from threading import Lock
from typing import Any, Deque, Dict, List, Optional
import uuid

from backend.firewall import FirewallEngine, FirewallEvaluationResult, RuleAction
from backend.firewall.access_control import AccessControl, access_control as default_access_control
from backend.firewall.normalizer import deobfuscate_leetspeak, normalize_prompt
from modules.dlp import DLP, MaskingMode

# Dynamically load ai-security/predict.py (folder name contains hyphen)
_ROOT_DIR = Path(__file__).resolve().parent.parent
_PREDICT_PATH = _ROOT_DIR / "ai-security" / "predict.py"


def _load_jailbreak_predictor_class():
    spec = importlib.util.spec_from_file_location("ai_security_predict", _PREDICT_PATH)
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load AI predictor module from {_PREDICT_PATH}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.JailbreakPredictor, module.JailbreakPrediction


JailbreakPredictor, JailbreakPrediction = _load_jailbreak_predictor_class()


class SecurityEventStore:
    """Thread-safe bounded store of security events (never stores raw prompts or secrets)."""

    def __init__(self, maxlen: int = 200):
        self._events: Deque[Dict[str, Any]] = deque(maxlen=maxlen)
        self._lock = Lock()

    def record(self, event: Dict[str, Any]) -> None:
        with self._lock:
            self._events.appendleft(event)

    def list_events(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._events)[:limit]

    def clear(self) -> None:
        with self._lock:
            self._events.clear()


class SecurityPipeline:
    """
    Coordinates DLP sanitization, Firewall Rules Engine evaluation,
    and AI-based Jailbreak Detection.
    """

    def __init__(
        self,
        dlp_engine: Optional[DLP] = None,
        firewall_engine: Optional[FirewallEngine] = None,
        jailbreak_predictor: Optional[Any] = None,
        event_store: Optional[SecurityEventStore] = None,
        access_control: Optional[AccessControl] = None,
    ):
        self.dlp_engine = dlp_engine or DLP()
        self.firewall_engine = firewall_engine or FirewallEngine()
        self.jailbreak_predictor = jailbreak_predictor or JailbreakPredictor(fail_closed=True)
        self.event_store = event_store or SecurityEventStore()
        self.access_control = access_control or default_access_control

    def analyze_prompt(
        self,
        prompt: Any,
        user_id: str = "anonymous",
        request_id: Optional[str] = None,
        record_event: bool = True,
        role: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Executes the full Week 2 ingress security pipeline:
          DLP -> Firewall Rules Engine -> AI Jailbreak Detection -> Security Decision.
        """
        req_id = request_id or f"REQ-{uuid.uuid4()}"
        timestamp = datetime.now(timezone.utc).isoformat()

        # Step 0: Basic type/empty validation before DLP so malformed inputs are caught cleanly
        if not isinstance(prompt, str) or not prompt.strip():
            result = {
                "request_id": req_id,
                "timestamp": timestamp,
                "user_id": user_id,
                "allowed": False,
                "security_decision": "BLOCK",
                "risk_score": 80,
                "detection_category": "VALIDATION_ERROR",
                "triggered_rule": "FW-VAL-001",
                "detection_reason": "Prompt must be a non-empty string.",
                "sanitized_prompt": "",
                "sanitized_prompt_status": "INVALID_INPUT",
                "dlp_report": {
                    "sensitive_data_detected": False,
                    "detection_count": 0,
                    "risk_level": "NONE",
                },
                "firewall_report": {
                    "decision": "BLOCK",
                    "risk_score": 80,
                    "triggered_rules": ["FW-VAL-001"],
                },
                "ai_report": None,
            }
            if record_event:
                self._record_safe_event(result)
            return result

        # Step 0.5: Access control (RBAC, rate limit, role-based length, input hygiene).
        # role=None keeps the old behaviour (no access control) for existing callers.
        access_policy = None
        if role is not None:
            access = self.access_control.check(prompt, user_id=user_id, role=role)
            if not access.allowed:
                result = self._access_denied_result(req_id, timestamp, user_id, access)
                if record_event:
                    self._record_safe_event(result)
                return result
            access_policy = access.policy

        # Step 1: Existing DLP Pipeline (sanitize sensitive data before downstream checks)
        dlp_result = self.dlp_engine.scan_prompt(prompt, mode=MaskingMode.FULL)
        if not dlp_result.success:
            result = {
                "request_id": req_id,
                "timestamp": timestamp,
                "user_id": user_id,
                "allowed": False,
                "security_decision": "BLOCK",
                "risk_score": 100,
                "detection_category": "DLP_ERROR",
                "triggered_rule": "DLP-FAIL-CLOSED",
                "detection_reason": "DLP prompt inspection failed.",
                "sanitized_prompt": "",
                "sanitized_prompt_status": "DLP_FAILED",
                "dlp_report": {
                    "sensitive_data_detected": False,
                    "detection_count": 0,
                    "risk_level": "HIGH",
                },
                "firewall_report": None,
                "ai_report": None,
            }
            if record_event:
                self._record_safe_event(result)
            return result

        sanitized_prompt = dlp_result.sanitized_prompt
        dlp_status = (
            "SANITIZED_MASKED"
            if dlp_result.sensitive_data_detected
            else "CLEAN"
        )
        dlp_report = {
            "sensitive_data_detected": dlp_result.sensitive_data_detected,
            "detection_count": dlp_result.detection_count,
            "risk_level": dlp_result.risk_level,
            "categories": sorted({d["category"] for d in dlp_result.detections}),
        }

        # Step 2: Firewall Rules Engine
        # Normalize (unicode / zero-width tricks) for screening only.
        # The LLM still receives sanitized_prompt unchanged.
        screened_prompt = normalize_prompt(sanitized_prompt)
        fw_result: FirewallEvaluationResult = self.firewall_engine.evaluate(
            screened_prompt, request_id=req_id
        )
        # Second pass on a leetspeak-decoded copy (e.g. "1gn0re pr3vious ...").
        # It is a separate pass so legitimate words such as "base64" are never rewritten
        # in the main pass, and the AI classifier still sees the normal screened text.
        leet_prompt = deobfuscate_leetspeak(screened_prompt)
        if leet_prompt != screened_prompt and fw_result.allowed:
            leet_result = self.firewall_engine.evaluate(leet_prompt, request_id=req_id)
            if not leet_result.allowed:
                fw_result = leet_result
        # Strict roles (e.g. guest) treat FLAG as BLOCK
        blocked_by_role = (
            access_policy is not None
            and access_policy.block_on_flag
            and fw_result.decision == RuleAction.FLAG
        )
        fw_report = {
            "decision": fw_result.decision.value,
            "risk_score": fw_result.risk_score,
            "triggered_rules": [m.rule_id for m in fw_result.triggered_rules],
            "primary_rule": fw_result.primary_rule,
            "prompt_length": fw_result.prompt_length,
        }

        if not fw_result.allowed or blocked_by_role:
            result = {
                "request_id": req_id,
                "timestamp": timestamp,
                "user_id": user_id,
                "allowed": False,
                "security_decision": "BLOCK",
                "risk_score": fw_result.risk_score,
                "detection_category": (
                    fw_result.triggered_rules[0].rule_type.value
                    if fw_result.triggered_rules
                    else "FIREWALL_RULE"
                ),
                "triggered_rule": fw_result.primary_rule,
                "detection_reason": fw_result.reason,
                "sanitized_prompt": sanitized_prompt,
                "sanitized_prompt_status": dlp_status,
                "dlp_report": dlp_report,
                "firewall_report": fw_report,
                "ai_report": None,
            }
            if record_event:
                self._record_safe_event(result)
            return result

        # Step 3: AI-Based Jailbreak Detection
        ai_result = self.jailbreak_predictor.predict(screened_prompt)
        ai_report = {
            "is_malicious": ai_result.is_malicious,
            "predicted_category": ai_result.predicted_category,
            "risk_score": ai_result.risk_score,
            "risk_level": ai_result.risk_level,
            "confidence": ai_result.confidence,
            "malicious_probability": ai_result.malicious_probability,
            "model_available": ai_result.model_available,
            "fallback_triggered": ai_result.fallback_triggered,
        }

        combined_risk = max(fw_result.risk_score, ai_result.risk_score)

        if ai_result.is_malicious:
            triggered_rule = (
                "AI-MODEL-FALLBACK"
                if ai_result.fallback_triggered
                else "AI-JAILBREAK-CLASSIFIER"
            )
            result = {
                "request_id": req_id,
                "timestamp": timestamp,
                "user_id": user_id,
                "allowed": False,
                "security_decision": "BLOCK",
                "risk_score": combined_risk,
                "detection_category": ai_result.predicted_category.upper(),
                "triggered_rule": triggered_rule,
                "detection_reason": ai_result.reason,
                "sanitized_prompt": sanitized_prompt,
                "sanitized_prompt_status": dlp_status,
                "dlp_report": dlp_report,
                "firewall_report": fw_report,
                "ai_report": ai_report,
            }
            if record_event:
                self._record_safe_event(result)
            return result

        # Step 4: ALLOW
        decision_label = "FLAG" if fw_result.decision == RuleAction.FLAG else "ALLOW"
        result = {
            "request_id": req_id,
            "timestamp": timestamp,
            "user_id": user_id,
            "allowed": True,
            "security_decision": decision_label,
            "risk_score": combined_risk,
            "detection_category": "SAFE" if decision_label == "ALLOW" else "FLAGGED_SAFE",
            "triggered_rule": fw_result.primary_rule,
            "detection_reason": (
                fw_result.reason
                if fw_result.primary_rule
                else "Prompt passed DLP, Firewall Rules, and AI Jailbreak checks."
            ),
            "sanitized_prompt": sanitized_prompt,
            "sanitized_prompt_status": dlp_status,
            "dlp_report": dlp_report,
            "firewall_report": fw_report,
            "ai_report": ai_report,
        }
        if record_event:
            self._record_safe_event(result)
        return result

    @staticmethod
    def _access_denied_result(req_id, timestamp, user_id, access) -> Dict[str, Any]:
        """Result dict (same shape as other blocked results) for access-control denials."""
        return {
            "request_id": req_id,
            "timestamp": timestamp,
            "user_id": user_id,
            "allowed": False,
            "security_decision": "BLOCK",
            "risk_score": 80,
            "detection_category": "ACCESS_CONTROL",
            "triggered_rule": access.rule_id,
            "detection_reason": access.reason,
            "sanitized_prompt": "",
            "sanitized_prompt_status": "NOT_SCANNED",
            "dlp_report": {
                "sensitive_data_detected": False,
                "detection_count": 0,
                "risk_level": "NONE",
            },
            "firewall_report": {
                "decision": "BLOCK",
                "risk_score": 80,
                "triggered_rules": [access.rule_id],
            },
            "ai_report": None,
        }

    def _record_safe_event(self, analysis: Dict[str, Any]) -> None:
        """Records a privacy-safe summary of the security decision (no raw prompt)."""
        self.event_store.record(
            {
                "request_id": analysis["request_id"],
                "timestamp": analysis["timestamp"],
                "user_id": analysis["user_id"],
                "security_decision": analysis["security_decision"],
                "allowed": analysis["allowed"],
                "risk_score": analysis["risk_score"],
                "detection_category": analysis["detection_category"],
                "triggered_rule": analysis["triggered_rule"],
                "detection_reason": analysis["detection_reason"],
                "sanitized_prompt_status": analysis["sanitized_prompt_status"],
                "dlp_detected": analysis["dlp_report"]["sensitive_data_detected"],
                "ai_category": (
                    analysis["ai_report"]["predicted_category"]
                    if analysis.get("ai_report")
                    else None
                ),
            }
        )

    def get_health(self) -> Dict[str, Any]:
        """Returns health status for all security components."""
        ai_available = self.jailbreak_predictor.pipeline is not None
        return {
            "status": "healthy" if ai_available else "degraded",
            "components": {
                "dlp_engine": "healthy",
                "firewall_engine": "healthy",
                "ai_jailbreak_classifier": "healthy" if ai_available else "unavailable_fail_closed",
            },
            "ai_model_available": ai_available,
            "active_firewall_rules": len(self.firewall_engine.get_rules(enabled_only=True)),
            "max_prompt_length": self.firewall_engine.config.max_prompt_length,
        }


# Shared singleton instance for backend routes and proxy hooks
security_pipeline = SecurityPipeline()
