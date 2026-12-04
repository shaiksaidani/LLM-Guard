"""
Input and prompt length validator for the Firewall Rules Engine.
"""

from typing import Any, Optional, Tuple
from backend.firewall.config import FirewallConfig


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

        if "\x00" in prompt:
            return False, "Prompt contains forbidden null-byte control characters.", prompt_len

        return True, None, prompt_len
