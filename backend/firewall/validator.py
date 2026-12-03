"""
Input and prompt length validator for the Firewall Rules Engine.
"""

import re
from typing import Any, Optional, Tuple
from backend.firewall.config import FirewallConfig

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff]")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class PromptValidator:
    """Validates incoming prompts for type safety, emptiness, control characters, and length limits."""

    def __init__(self, config: FirewallConfig):
        self.config = config

    def validate(self, prompt: Any) -> Tuple[bool, Optional[str], int]:
        """
        Validates a prompt before rule evaluation.

        Returns:
            (is_valid, error_reason, prompt_length)
        """
        if not isinstance(prompt, str):
            return False, "Invalid prompt type: prompt must be a string.", 0

        stripped = prompt.strip()
        if not stripped:
            return False, "Prompt must be a non-empty string.", len(prompt)

        prompt_len = len(prompt)
        if prompt_len < self.config.min_prompt_length:
            return (
                False,
                f"Prompt length ({prompt_len}) is below minimum allowed ({self.config.min_prompt_length}).",
                prompt_len,
            )

        if prompt_len > self.config.max_prompt_length:
            return (
                False,
                f"Prompt length ({prompt_len}) exceeds maximum allowed ({self.config.max_prompt_length} characters).",
                prompt_len,
            )

        if "\x00" in prompt or _CONTROL_CHAR_RE.search(prompt):
            return False, "Prompt contains forbidden control characters.", prompt_len

        if _ZERO_WIDTH_RE.search(prompt):
            return False, "Prompt contains forbidden invisible zero-width obfuscation characters.", prompt_len

        return True, None, prompt_len
