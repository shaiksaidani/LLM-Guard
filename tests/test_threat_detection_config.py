
import pytest

from modules.threat_detection.config import ThreatDetectionConfig


def test_default_config_values():
    config = ThreatDetectionConfig()

    assert config.suspicious_threshold == 30
    assert config.malicious_threshold == 70
    assert config.max_prompt_length == 4000
    assert config.use_nlp_classifier is True


def test_valid_custom_config():
    config = ThreatDetectionConfig(
        suspicious_threshold=20,
        malicious_threshold=80,
        max_prompt_length=2000,
        nlp_injection_threshold=0.7,
        nlp_threat_score=60
    )

    assert config.suspicious_threshold == 20
    assert config.malicious_threshold == 80
    assert config.max_prompt_length == 2000


@pytest.mark.parametrize(
    "field,value",
    [
        ("suspicious_threshold", -1),
        ("suspicious_threshold", 101),
        ("malicious_threshold", -1),
        ("malicious_threshold", 101),
        ("max_prompt_length", 0),
        ("max_prompt_length", -10),
        ("nlp_injection_threshold", -0.1),
        ("nlp_injection_threshold", 1.1),
        ("nlp_threat_score", -1),
        ("nlp_threat_score", 101),
    ]
)
def test_invalid_config_values(field, value):
    with pytest.raises(ValueError):
        ThreatDetectionConfig(**{field: value})


@pytest.mark.parametrize(
    "suspicious,malicious",
    [
        (70, 70),
        (80, 60),
    ]
)
def test_invalid_threshold_relationship(suspicious, malicious):
    with pytest.raises(ValueError):
        ThreatDetectionConfig(
            suspicious_threshold=suspicious,
            malicious_threshold=malicious
        )


def test_boundary_values_are_accepted():
    config = ThreatDetectionConfig(
        suspicious_threshold=0,
        malicious_threshold=100,
        nlp_injection_threshold=1.0,
        nlp_threat_score=100
    )

    assert config.suspicious_threshold == 0
    assert config.malicious_threshold == 100
