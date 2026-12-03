"""
Pydantic schemas and data structures for the LLM-Guard Firewall Rules Engine.
"""

from enum import Enum
import re
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field, field_validator


class RuleAction(str, Enum):
    """Action taken when a firewall rule matches."""
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    FLAG = "FLAG"


class RuleType(str, Enum):
    """Supported firewall rule evaluation types."""
    LENGTH = "LENGTH"
    KEYWORD = "KEYWORD"
    PATTERN = "PATTERN"
    SYSTEM_INSTRUCTION = "SYSTEM_INSTRUCTION"
    ALLOWLIST = "ALLOWLIST"


class FirewallRule(BaseModel):
    """Configurable firewall security rule."""
    id: str = Field(..., description="Unique rule identifier.")
    name: str = Field(..., description="Human-readable rule name.")
    description: str = Field(default="", description="Rule purpose and security rationale.")
    rule_type: RuleType = Field(..., description="Evaluation mechanism for this rule.")
    action: RuleAction = Field(default=RuleAction.BLOCK, description="Decision when rule triggers.")
    priority: int = Field(default=100, ge=1, le=1000, description="Lower number executes first.")
    enabled: bool = Field(default=True, description="Whether the rule is active.")
    keywords: List[str] = Field(default_factory=list, description="Restricted keywords for KEYWORD rules.")
    patterns: List[str] = Field(default_factory=list, description="Regex patterns for PATTERN/SYSTEM_INSTRUCTION rules.")
    case_sensitive: bool = Field(default=False, description="Whether matching is case-sensitive.")
    severity: str = Field(default="HIGH", description="Severity level: LOW, MEDIUM, HIGH, CRITICAL.")
    risk_points: int = Field(default=50, ge=0, le=100, description="Risk score contribution when triggered.")

    @field_validator("patterns")
    @classmethod
    def validate_regex_patterns(cls, patterns: List[str]) -> List[str]:
        """Fail fast if a configured regex pattern is syntactically invalid."""
        for pat in patterns:
            try:
                re.compile(pat)
            except re.error as exc:
                raise ValueError(f"Invalid regex pattern in firewall rule: {exc}") from exc
        return patterns


class RuleMatch(BaseModel):
    """Details of a single triggered firewall rule (never stores raw prompt text)."""
    rule_id: str
    rule_name: str
    rule_type: RuleType
    action: RuleAction
    priority: int
    severity: str
    risk_points: int
    reason: str


class FirewallEvaluationResult(BaseModel):
    """Structured security decision returned by the FirewallEngine."""
    decision: RuleAction = Field(..., description="Final decision: ALLOW, BLOCK, or FLAG.")
    allowed: bool = Field(..., description="True if prompt may proceed, False if blocked.")
    risk_score: int = Field(default=0, ge=0, le=100, description="Aggregated firewall risk score (0-100).")
    triggered_rules: List[RuleMatch] = Field(default_factory=list, description="All rules that matched.")
    primary_rule: Optional[str] = Field(default=None, description="Highest-priority rule ID that determined the decision.")
    reason: Optional[str] = Field(default=None, description="Human-readable explanation for the decision.")
    prompt_length: int = Field(default=0, ge=0, description="Character length of evaluated prompt.")
    metadata: Dict[str, Any] = Field(default_factory=dict, description="Additional non-sensitive evaluation metadata.")
