"""
Core Firewall Rules Engine for LLM-Guard.
Orchestrates prompt validation, priority-ordered rule evaluation,
security decisioning, and structured security logging.
"""

import logging
from typing import Any, Dict, List, Optional

from backend.firewall.config import FirewallConfig
from backend.firewall.rules import evaluate_rule
from backend.firewall.schemas import (
    FirewallEvaluationResult,
    FirewallRule,
    RuleAction,
    RuleMatch,
    RuleType,
)
from backend.firewall.validator import PromptValidator

logger = logging.getLogger("llm_guard.firewall")


class FirewallEngine:
    """
    Configurable Firewall Rules Engine.
    Evaluates incoming prompts against length constraints and prioritized security policies.
    """

    def __init__(self, config: Optional[FirewallConfig] = None):
        self.config = config or FirewallConfig()
        self.validator = PromptValidator(self.config)

    def get_rules(self, enabled_only: bool = False) -> List[FirewallRule]:
        """Returns configured rules sorted by priority (ascending)."""
        rules = [r for r in self.config.rules if (r.enabled or not enabled_only)]
        return sorted(rules, key=lambda r: r.priority)

    def add_rule(self, rule: FirewallRule) -> None:
        """Adds or replaces a rule by ID."""
        self.config.rules = [r for r in self.config.rules if r.id != rule.id]
        self.config.rules.append(rule)

    def set_rule_enabled(self, rule_id: str, enabled: bool) -> Optional[FirewallRule]:
        """Enables or disables a rule by ID; returns the updated rule or None if not found."""
        for rule in self.config.rules:
            if rule.id == rule_id:
                rule.enabled = enabled
                return rule
        return None

    def remove_rule(self, rule_id: str) -> bool:
        """Removes a rule by ID; returns True if a rule was removed."""
        before = len(self.config.rules)
        self.config.rules = [r for r in self.config.rules if r.id != rule_id]
        return len(self.config.rules) < before

    def evaluate(self, prompt: Any, request_id: Optional[str] = None) -> FirewallEvaluationResult:
        """
        Evaluates an incoming prompt against validation and firewall rules.
        Never logs raw prompt content to protect user privacy and credentials.
        """
        try:
            is_valid, val_error, prompt_len = self.validator.validate(prompt)
            if not is_valid:
                length_match = RuleMatch(
                    rule_id="FW-VAL-001",
                    rule_name="Prompt Input & Length Validation",
                    rule_type=RuleType.LENGTH,
                    action=RuleAction.BLOCK,
                    priority=1,
                    severity="HIGH",
                    risk_points=80,
                    reason=val_error or "Prompt validation failed.",
                )
                self._log_decision(request_id, RuleAction.BLOCK, length_match.rule_id, prompt_len, 80)
                return FirewallEvaluationResult(
                    decision=RuleAction.BLOCK,
                    allowed=False,
                    risk_score=80,
                    triggered_rules=[length_match],
                    primary_rule=length_match.rule_id,
                    reason=val_error,
                    prompt_length=prompt_len,
                    metadata={"validation_passed": False},
                )

            ordered_rules = self.get_rules(enabled_only=True)
            triggered: List[RuleMatch] = []

            for rule in ordered_rules:
                if (
                    rule.rule_type == RuleType.SYSTEM_INSTRUCTION
                    and not self.config.enforce_system_instruction_safety
                ):
                    continue

                match = evaluate_rule(prompt, rule)
                if match:
                    if rule.rule_type == RuleType.ALLOWLIST and rule.action == RuleAction.ALLOW:
                        self._log_decision(request_id, RuleAction.ALLOW, rule.id, prompt_len, 0)
                        return FirewallEvaluationResult(
                            decision=RuleAction.ALLOW,
                            allowed=True,
                            risk_score=0,
                            triggered_rules=[match],
                            primary_rule=rule.id,
                            reason=f"Explicitly allowed by rule {rule.id}.",
                            prompt_length=prompt_len,
                            metadata={"validation_passed": True, "allowlist_override": True},
                        )
                    triggered.append(match)

            if not triggered:
                self._log_decision(request_id, RuleAction.ALLOW, None, prompt_len, 0)
                return FirewallEvaluationResult(
                    decision=RuleAction.ALLOW,
                    allowed=True,
                    risk_score=0,
                    triggered_rules=[],
                    primary_rule=None,
                    reason="No firewall policy violations detected.",
                    prompt_length=prompt_len,
                    metadata={"validation_passed": True},
                )

            # Determine highest-priority blocking or flagging rule
            has_block = any(m.action == RuleAction.BLOCK for m in triggered)
            has_flag = any(m.action == RuleAction.FLAG for m in triggered)

            if has_block or (has_flag and self.config.block_on_flag):
                final_decision = RuleAction.BLOCK
                allowed = False
            else:
                final_decision = RuleAction.FLAG
                allowed = True

            # Aggregate risk score capped at 100
            total_risk = min(100, sum(m.risk_points for m in triggered))
            blocking_matches = [m for m in triggered if m.action == RuleAction.BLOCK]
            primary = blocking_matches[0] if blocking_matches else triggered[0]

            self._log_decision(request_id, final_decision, primary.rule_id, prompt_len, total_risk)
            return FirewallEvaluationResult(
                decision=final_decision,
                allowed=allowed,
                risk_score=total_risk,
                triggered_rules=triggered,
                primary_rule=primary.rule_id,
                reason=primary.reason,
                prompt_length=prompt_len,
                metadata={"validation_passed": True, "match_count": len(triggered)},
            )

        except Exception as exc:
            # Fail-closed security behavior on unexpected engine errors
            action = RuleAction.BLOCK if self.config.fail_closed_on_error else RuleAction.ALLOW
            logger.error(
                "firewall_error request_id=%s error_type=%s fallback=%s",
                request_id or "unknown",
                type(exc).__name__,
                action.value,
            )
            return FirewallEvaluationResult(
                decision=action,
                allowed=(action == RuleAction.ALLOW),
                risk_score=100 if action == RuleAction.BLOCK else 0,
                triggered_rules=[],
                primary_rule="FW-ERR-FALLBACK",
                reason=f"Firewall evaluation error ({type(exc).__name__}); applied fallback policy: {action.value}.",
                prompt_length=len(prompt) if isinstance(prompt, str) else 0,
                metadata={"error_fallback": True},
            )

    @staticmethod
    def _log_decision(
        request_id: Optional[str],
        decision: RuleAction,
        rule_id: Optional[str],
        prompt_length: int,
        risk_score: int,
    ) -> None:
        """Structured security logging without exposing prompt content."""
        logger.info(
            "firewall_decision request_id=%s decision=%s rule_id=%s prompt_length=%d risk_score=%d",
            request_id or "N/A",
            decision.value,
            rule_id or "NONE",
            prompt_length,
            risk_score,
        )
