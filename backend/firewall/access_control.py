"""
Access-control layer of the firewall (RBAC + rate limit + input hygiene).

Runs BEFORE the rule engine (it is cheap). Usage:

    from backend.firewall.access_control import access_control
    decision = access_control.check(prompt, user_id="u1", role="user")
    if not decision.allowed:
        ...block using decision.reason / decision.rule_id
"""

from dataclasses import asdict, dataclass
from typing import Optional

from backend.firewall.normalizer import has_control_chars, has_long_repeat
from backend.firewall.rate_limiter import RateLimiter
from backend.firewall.rbac import RolePolicy, get_policy


@dataclass
class AccessDecision:
    allowed: bool
    reason: Optional[str] = None
    rule_id: Optional[str] = None
    role: Optional[str] = None
    policy: Optional[RolePolicy] = None

    def to_dict(self) -> dict:
        """Safe for logging (policy object is excluded)."""
        d = asdict(self)
        d.pop("policy", None)
        d["role"] = self.role
        return d


class AccessControl:
    def __init__(self, limiter: Optional[RateLimiter] = None):
        self.limiter = limiter or RateLimiter()

    @staticmethod
    def _deny(reason: str, rule_id: str, role, policy=None) -> AccessDecision:
        return AccessDecision(False, reason, rule_id, str(role) if role is not None else None, policy)

    def check(self, prompt, user_id: str = "anonymous", role="guest") -> AccessDecision:
        # 1. RBAC: role must be known (fail-closed)
        policy = get_policy(role)
        if policy is None:
            return self._deny("Unknown or invalid user role.", "FW-RBAC-001", role)
        role_name = policy.role.value

        # 2. Rate limit (limit depends on role)
        if not self.limiter.allow(str(user_id), policy.rate_limit_per_minute):
            return self._deny("Rate limit exceeded. Please try again later.", "FW-RATE-001", role_name, policy)

        # 3. Type check
        if not isinstance(prompt, str):
            return self._deny("Invalid prompt type: prompt must be a string.", "FW-VAL-001", role_name, policy)

        # 4. Role-based length limit
        if len(prompt) > policy.max_prompt_length:
            return self._deny(
                f"Prompt exceeds the {policy.max_prompt_length}-character limit for role '{role_name}'.",
                "FW-RBAC-002",
                role_name,
                policy,
            )

        # 5. Input hygiene
        if has_control_chars(prompt):
            return self._deny("Prompt contains forbidden control characters.", "FW-VAL-002", role_name, policy)
        if has_long_repeat(prompt):
            return self._deny("Prompt contains excessive repeated characters.", "FW-VAL-003", role_name, policy)

        return AccessDecision(True, None, None, role_name, policy)


# Shared instance used by the pipeline
access_control = AccessControl()
