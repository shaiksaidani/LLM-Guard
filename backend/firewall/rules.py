"""
Modular rule evaluators for the LLM-Guard Firewall Rules Engine.
"""

import re
from typing import Optional

from backend.firewall.schemas import FirewallRule, RuleMatch, RuleType


def evaluate_keyword_rule(prompt: str, rule: FirewallRule) -> Optional[RuleMatch]:
    """Evaluates a KEYWORD rule using whole-word/phrase boundary matching."""
    flags = 0 if rule.case_sensitive else re.IGNORECASE
    for kw in rule.keywords:
        if not kw:
            continue
        pattern = r"\b" + re.escape(kw) + r"\b"
        if re.search(pattern, prompt, flags=flags):
            return RuleMatch(
                rule_id=rule.id,
                rule_name=rule.name,
                rule_type=rule.rule_type,
                action=rule.action,
                priority=rule.priority,
                severity=rule.severity,
                risk_points=rule.risk_points,
                reason=f"Restricted keyword policy triggered ({rule.name}).",
            )
    return None


def evaluate_pattern_rule(prompt: str, rule: FirewallRule) -> Optional[RuleMatch]:
    """Evaluates a PATTERN or SYSTEM_INSTRUCTION rule using configured regular expressions."""
    flags = 0 if rule.case_sensitive else re.IGNORECASE
    for pattern in rule.patterns:
        if not pattern:
            continue
        if re.search(pattern, prompt, flags=flags):
            return RuleMatch(
                rule_id=rule.id,
                rule_name=rule.name,
                rule_type=rule.rule_type,
                action=rule.action,
                priority=rule.priority,
                severity=rule.severity,
                risk_points=rule.risk_points,
                reason=f"Suspicious instruction pattern matched ({rule.name}).",
            )
    return None


def evaluate_rule(prompt: str, rule: FirewallRule) -> Optional[RuleMatch]:
    """Dispatches rule evaluation based on rule_type."""
    if not rule.enabled:
        return None

    if rule.rule_type == RuleType.KEYWORD:
        return evaluate_keyword_rule(prompt, rule)
    if rule.rule_type in (RuleType.PATTERN, RuleType.SYSTEM_INSTRUCTION, RuleType.ALLOWLIST):
        return evaluate_pattern_rule(prompt, rule)
    return None
