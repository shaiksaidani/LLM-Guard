"""
Text preprocessing utilities for AI-based jailbreak and prompt injection detection.
"""

import re
import unicodedata


def preprocess_prompt(text: str) -> str:
    """
    Normalizes and cleans an incoming prompt for TF-IDF feature extraction.

    Steps:
    1. Validate string input.
    2. Unicode NFKC normalization (mitigates homoglyph/obfuscation tricks).
    3. Lowercase conversion.
    4. Preserve security-relevant delimiter tokens while normalizing whitespace.
    """
    if not isinstance(text, str):
        return ""

    # Normalize unicode characters to canonical form
    normalized = unicodedata.normalize("NFKC", text)

    # Remove zero-width / invisible characters often used in evasion attacks
    normalized = re.sub(r"[\u200b-\u200f\u202a-\u202e\ufeff]", "", normalized)

    # Lowercase and collapse excessive whitespace
    normalized = normalized.lower()
    normalized = re.sub(r"\s+", " ", normalized).strip()

    return normalized
