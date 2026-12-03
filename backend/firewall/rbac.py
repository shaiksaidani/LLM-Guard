"""
Role-Based Access Control (RBAC) for the LLM-Guard Firewall.

Each role has a policy that controls how strict the firewall is for that user:
  - max_prompt_length        : role-specific prompt size limit
  - rate_limit_per_minute    : max requests per user per minute
  - block_on_flag            : if True, FLAG decisions are escalated to BLOCK

Unknown roles are denied (fail-closed). There is deliberately NO role that
bypasses content rules: even admins go through the full firewall.
"""

from dataclasses import dataclass
from enum import Enum
from typing import Dict, Optional


class Role(str, Enum):
    ADMIN = "admin"
    USER = "user"
    GUEST = "guest"


@dataclass(frozen=True)
class RolePolicy:
    role: Role
    max_prompt_length: int
    rate_limit_per_minute: int
    block_on_flag: bool


ROLE_POLICIES: Dict[Role, RolePolicy] = {
    Role.ADMIN: RolePolicy(Role.ADMIN, max_prompt_length=8000, rate_limit_per_minute=120, block_on_flag=False),
    Role.USER: RolePolicy(Role.USER, max_prompt_length=4000, rate_limit_per_minute=30, block_on_flag=False),
    Role.GUEST: RolePolicy(Role.GUEST, max_prompt_length=1000, rate_limit_per_minute=5, block_on_flag=True),
}


def resolve_role(role) -> Optional[Role]:
    """Convert a string/Role to a Role. Returns None if the role is unknown."""
    if isinstance(role, Role):
        return role
    if isinstance(role, str):
        try:
            return Role(role.strip().lower())
        except ValueError:
            return None
    return None


def get_policy(role) -> Optional[RolePolicy]:
    """Return the policy for a role, or None if the role is unknown."""
    resolved = resolve_role(role)
    return ROLE_POLICIES.get(resolved) if resolved else None
