"""
Prompt normalization helpers.

Attackers hide jailbreak phrases using zero-width characters or look-alike
unicode (e.g. fullwidth letters). Normalizing the prompt BEFORE regex/keyword
matching makes the existing firewall rules much harder to evade.
"""

import re
import unicodedata

_ZERO_WIDTH = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")
# Control chars except tab (\x09), newline (\x0a) and carriage return (\x0d)
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


# Leetspeak digits -> letters. Only applied inside words that mix letters and digits,
# so plain numbers (555-0100, 12 * 7, 2024) are never changed.
_LEET_MAP = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t"})
_MIXED_TOKEN = re.compile(r"\b(?=[0-9A-Za-z]*[A-Za-z])(?=[0-9A-Za-z]*[0-9])[0-9A-Za-z]+\b")


def deobfuscate_leetspeak(text: str) -> str:
    """Decode leetspeak (e.g. "1gn0re pr3vious") inside words that mix letters and digits."""
    return _MIXED_TOKEN.sub(lambda m: m.group(0).translate(_LEET_MAP), text)


def normalize_prompt(text: str) -> str:
    """NFKC-normalize and strip zero-width characters."""
    text = unicodedata.normalize("NFKC", text)
    return _ZERO_WIDTH.sub("", text)


def has_control_chars(text: str) -> bool:
    return bool(_CONTROL.search(text))


def has_long_repeat(text: str, max_run: int = 200) -> bool:
    """True if one character repeats more than max_run times in a row (flooding)."""
    return bool(re.search(r"(.)\1{%d,}" % max_run, text, flags=re.DOTALL))
