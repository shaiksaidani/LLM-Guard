"""
Privacy-safe JSONL Security Event Audit Logger for LLM-Guard.
Persists security decisions and telemetry to disk without ever storing
raw prompts, PII, or credentials.
"""

from collections import Counter
import json
import os
from pathlib import Path
from threading import Lock
from typing import Any, Dict, List, Optional

_ALLOWED_EVENT_FIELDS = {
    "request_id",
    "timestamp",
    "user_id",
    "security_decision",
    "allowed",
    "risk_score",
    "detection_category",
    "triggered_rule",
    "detection_reason",
    "sanitized_prompt_status",
    "dlp_detected",
    "ai_category",
}


class SecurityAuditLogger:
    """Thread-safe JSONL audit logger for security events."""

    def __init__(self, log_path: Optional[Path] = None):
        env_path = os.getenv("LLM_GUARD_AUDIT_LOG_PATH")
        if log_path is not None:
            self.log_path = Path(log_path)
        elif env_path:
            self.log_path = Path(env_path)
        else:
            self.log_path = Path(__file__).resolve().parent.parent / "logs" / "security_events.jsonl"
        self._lock = Lock()

    @staticmethod
    def _sanitize_event(event: Dict[str, Any]) -> Dict[str, Any]:
        """Allowlist-filters event fields so raw prompts or secrets are never persisted."""
        return {k: v for k, v in event.items() if k in _ALLOWED_EVENT_FIELDS}

    def log_event(self, event: Dict[str, Any]) -> None:
        """Appends a sanitized security event as a single JSON line."""
        safe_event = self._sanitize_event(event)
        with self._lock:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(safe_event) + "\n")

    def read_recent(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Reads the most recent `limit` events from the JSONL log (newest first)."""
        with self._lock:
            if not self.log_path.exists():
                return []
            with open(self.log_path, "r", encoding="utf-8") as f:
                lines = [ln.strip() for ln in f if ln.strip()]

        parsed: List[Dict[str, Any]] = []
        for ln in reversed(lines[-limit:]):
            try:
                parsed.append(json.loads(ln))
            except json.JSONDecodeError:
                continue
        return parsed

    def get_stats(self) -> Dict[str, Any]:
        """Computes aggregated security statistics from recorded events."""
        events = self.read_recent(limit=1000)
        total = len(events)
        allowed = sum(1 for e in events if e.get("allowed") is True)
        blocked = total - allowed
        dlp_hits = sum(1 for e in events if e.get("dlp_detected") is True)

        rule_counts = Counter(
            e["triggered_rule"] for e in events if e.get("triggered_rule")
        )
        cat_counts = Counter(
            e["detection_category"] for e in events if e.get("detection_category")
        )

        return {
            "total_events": total,
            "allowed_count": allowed,
            "blocked_count": blocked,
            "block_rate": round(blocked / total, 4) if total > 0 else 0.0,
            "dlp_detections": dlp_hits,
            "top_triggered_rules": dict(rule_counts.most_common(10)),
            "category_breakdown": dict(cat_counts),
        }
