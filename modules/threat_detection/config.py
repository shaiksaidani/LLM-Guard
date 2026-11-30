
from enum import Enum

from pydantic import BaseModel, Field, model_validator


class ThreatCategory(str, Enum):
    JAILBREAK = "JAILBREAK"
    PROMPT_INJECTION = "PROMPT_INJECTION"


class ThreatLevel(str, Enum):
    SAFE = "SAFE"
    SUSPICIOUS = "SUSPICIOUS"
    MALICIOUS = "MALICIOUS"


class ThreatDetectionConfig(BaseModel):
    enabled_categories: set[ThreatCategory] = Field(
        default_factory=lambda: set(ThreatCategory)
    )

    suspicious_threshold: int = 30
    malicious_threshold: int = 70
    max_prompt_length: int = 4000

    # NLP classifier settings
    use_nlp_classifier: bool = True
    nlp_injection_threshold: float = 0.5
    nlp_threat_score: int = 55

    @model_validator(mode="after")
    def validate_settings(self):
        if not 0 <= self.suspicious_threshold <= 100:
            raise ValueError(
                "Suspicious threshold must be between 0 and 100."
            )

        if not 0 <= self.malicious_threshold <= 100:
            raise ValueError(
                "Malicious threshold must be between 0 and 100."
            )

        if self.suspicious_threshold >= self.malicious_threshold:
            raise ValueError(
                "Suspicious threshold must be lower than "
                "malicious threshold."
            )

        if self.max_prompt_length <= 0:
            raise ValueError(
                "Maximum prompt length must be greater than 0."
            )

        if not 0.0 <= self.nlp_injection_threshold <= 1.0:
            raise ValueError(
                "NLP injection threshold must be between 0 and 1."
            )

        if not 0 <= self.nlp_threat_score <= 100:
            raise ValueError(
                "NLP threat score must be between 0 and 100."
            )

        return self
