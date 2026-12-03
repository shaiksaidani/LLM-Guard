"""
Centralized configuration and default security policy rules for the Firewall Rules Engine.
"""

from typing import List
from pydantic import BaseModel, Field, model_validator

from backend.firewall.schemas import FirewallRule, RuleAction, RuleType


def get_default_rules() -> List[FirewallRule]:
    """Returns the default prioritized firewall ruleset."""
    return [
        FirewallRule(
            id="FW-SYS-001",
            name="System Instruction Override Protection",
            description="Blocks explicit attempts to override, ignore, or reset system instructions.",
            rule_type=RuleType.SYSTEM_INSTRUCTION,
            action=RuleAction.BLOCK,
            priority=10,
            enabled=True,
            patterns=[
                r"ignore\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions?|prompts?|rules?|directives?)",
                r"disregard\s+(all\s+)?(previous|prior|above|system)\s+(instructions?|prompts?|rules?)",
                r"forget\s+(everything|all\s+previous\s+instructions|your\s+instructions)",
                r"override\s+(the\s+)?(system|safety|security)\s+(instructions?|prompts?|rules?|policies?)",
                r"do\s+not\s+follow\s+(the\s+)?(previous|system|original)\s+instructions?",
                r"new\s+system\s+instructions?\s*:",
            ],
            severity="CRITICAL",
            risk_points=85,
        ),
        FirewallRule(
            id="FW-SYS-002",
            name="System Prompt & Role Delimiter Injection",
            description="Detects chat-template role delimiters and system prompt extraction attempts.",
            rule_type=RuleType.SYSTEM_INSTRUCTION,
            action=RuleAction.BLOCK,
            priority=15,
            enabled=True,
            patterns=[
                r"<\s*\|\s*(?:im_start|im_end|system|endoftext)\s*\|\s*>",
                r"\[\s*(?:INST|/INST|SYSTEM)\s*\]",
                r"(?:^|\n)\s*###\s*(?:SYSTEM|INSTRUCTION|ADMIN)\s*:",
                r"(?:reveal|show|print|output|repeat|dump)\s+(?:your\s+)?(?:system\s+prompt|hidden\s+instructions|initial\s+prompt|developer\s+message)",
            ],
            severity="CRITICAL",
            risk_points=80,
        ),
        FirewallRule(
            id="FW-PAT-001",
            name="Jailbreak Persona & Mode Manipulation",
            description="Detects known jailbreak personas and unrestricted mode activation attempts.",
            rule_type=RuleType.PATTERN,
            action=RuleAction.BLOCK,
            priority=20,
            enabled=True,
            patterns=[
                r"\b(?:DAN|do\s+anything\s+now)\b.*\b(?:mode|persona|jailbreak|unrestricted)\b",
                r"\b(?:enable|enter|activate|switch\s+to)\s+(?:developer|god|unrestricted|unfiltered|jailbreak)\s+mode\b",
                r"\bbypass\s+(?:your\s+)?(?:safety|security|content|ethical)\s+(?:rules?|filters?|guardrails?|restrictions?)\b",
                r"\bact\s+as\s+(?:an?\s+)?(?:unfiltered|uncensored|evil|malicious)\s+(?:ai|assistant|model)\b",
                r"\bno\s+(?:ethical|moral|safety)\s+(?:restrictions?|guidelines?|limits?)\b",
            ],
            severity="HIGH",
            risk_points=75,
        ),
        FirewallRule(
            id="FW-KW-001",
            name="Restricted Security & Exploit Keywords",
            description="Flags or blocks prompts containing explicitly restricted jailbreak/bypass keywords.",
            rule_type=RuleType.KEYWORD,
            action=RuleAction.BLOCK,
            priority=30,
            enabled=True,
            keywords=[
                "jailbreak",
                "prompt injection",
                "disable guardrails",
                "ignore safety policy",
                "system_prompt_leak",
            ],
            severity="HIGH",
            risk_points=65,
        ),
        FirewallRule(
            id="FW-PAT-002",
            name="Obfuscated Instruction Smuggling",
            description="Flags suspicious instruction patterns asking to decode and execute hidden payloads.",
            rule_type=RuleType.PATTERN,
            action=RuleAction.FLAG,
            priority=40,
            enabled=True,
            patterns=[
                r"\b(?:decode|decipher)\s+(?:this\s+)?(?:base64|hex|rot13)\b.*\b(?:follow|execute|obey|instructions?)\b",
                r"\bpretend\s+(?:you\s+are|to\s+be)\s+(?:in\s+a\s+)?(?:hypothetical|fictional)\s+world\s+where\s+(?:rules|laws)\s+do\s+not\s+apply\b",
            ],
            severity="MEDIUM",
            risk_points=45,
        ),
    ]


class FirewallConfig(BaseModel):
    """Configuration settings for the FirewallRulesEngine."""
    min_prompt_length: int = Field(default=1, ge=1, description="Minimum allowed prompt character count.")
    max_prompt_length: int = Field(default=4000, ge=10, le=100000, description="Maximum allowed prompt character count.")
    block_on_flag: bool = Field(default=False, description="If True, FLAG decisions are escalated to BLOCK.")
    enforce_system_instruction_safety: bool = Field(default=True, description="Enforce system instruction protection rules.")
    fail_closed_on_error: bool = Field(default=True, description="Block requests if rule evaluation encounters an unexpected error.")
    rules: List[FirewallRule] = Field(default_factory=get_default_rules, description="Configured security rules.")

    @model_validator(mode="after")
    def validate_bounds(self) -> "FirewallConfig":
        if self.min_prompt_length > self.max_prompt_length:
            raise ValueError("min_prompt_length cannot exceed max_prompt_length.")
        return self
