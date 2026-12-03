"""
Reusable prediction module for AI-Based Jailbreak & Prompt Injection Detection.
Safely handles model loading failures with an explicit configurable fallback policy.
"""

import logging
import sys
from pathlib import Path
from typing import Any, Dict, Optional

import joblib
from pydantic import BaseModel, Field

AI_SEC_DIR = Path(__file__).resolve().parent
if str(AI_SEC_DIR) not in sys.path:
    sys.path.insert(0, str(AI_SEC_DIR))

from preprocessing import preprocess_prompt  # noqa: E402

logger = logging.getLogger("llm_guard.ai_security")

DEFAULT_MODEL_PATH = AI_SEC_DIR / "models" / "jailbreak_classifier.joblib"


class JailbreakPrediction(BaseModel):
    """Structured prediction output from the AI Jailbreak Detector."""
    is_malicious: bool = Field(..., description="True if prompt is classified as malicious/jailbreak.")
    predicted_category: str = Field(..., description="Predicted class label (e.g., normal, jailbreak, direct_injection).")
    risk_score: int = Field(..., ge=0, le=100, description="Normalized risk score (0-100).")
    risk_level: str = Field(..., description="Risk level: LOW, MEDIUM, HIGH, CRITICAL.")
    confidence: float = Field(..., ge=0.0, le=1.0, description="Model confidence for predicted category.")
    malicious_probability: float = Field(..., ge=0.0, le=1.0, description="Probability that prompt is non-normal.")
    model_available: bool = Field(default=True, description="Whether the ML model was successfully loaded.")
    fallback_triggered: bool = Field(default=False, description="True if fallback security policy was applied.")
    reason: str = Field(default="", description="Explanation of classification or fallback.")


class JailbreakPredictor:
    """
    Loads the trained TF-IDF + LogisticRegression classifier and provides
    safe, deterministic prompt risk classification.
    """

    def __init__(
        self,
        model_path: Optional[Path] = None,
        malicious_threshold: float = 0.50,
        fail_closed: bool = True,
    ):
        self.model_path = Path(model_path) if model_path else DEFAULT_MODEL_PATH
        self.malicious_threshold = malicious_threshold
        self.fail_closed = fail_closed
        self.pipeline = None
        self.model_error: Optional[str] = None
        self._load_model()

    def _load_model(self) -> None:
        """Loads the serialized scikit-learn pipeline safely."""
        try:
            if not self.model_path.exists():
                self.model_error = f"Model file not found: {self.model_path.name}"
                logger.error("ai_model_load_failed reason=%s", self.model_error)
                self.pipeline = None
                return
            self.pipeline = joblib.load(self.model_path)
            self.model_error = None
        except Exception as exc:
            self.model_error = f"Model load error: {type(exc).__name__}"
            logger.error("ai_model_load_failed reason=%s", self.model_error)
            self.pipeline = None

    @staticmethod
    def _compute_risk_level(risk_score: int) -> str:
        if risk_score >= 80:
            return "CRITICAL"
        if risk_score >= 60:
            return "HIGH"
        if risk_score >= 35:
            return "MEDIUM"
        return "LOW"

    def _fallback_prediction(self, reason: str) -> JailbreakPrediction:
        """Explicit fallback policy when classifier is unavailable or errors."""
        if self.fail_closed:
            return JailbreakPrediction(
                is_malicious=True,
                predicted_category="MODEL_UNAVAILABLE",
                risk_score=100,
                risk_level="CRITICAL",
                confidence=1.0,
                malicious_probability=1.0,
                model_available=False,
                fallback_triggered=True,
                reason=f"Classifier unavailable ({reason}); fail-closed policy blocked request.",
            )
        return JailbreakPrediction(
            is_malicious=False,
            predicted_category="MODEL_UNAVAILABLE",
            risk_score=0,
            risk_level="LOW",
            confidence=0.0,
            malicious_probability=0.0,
            model_available=False,
            fallback_triggered=True,
            reason=f"Classifier unavailable ({reason}); fail-open policy allowed request.",
        )

    def predict(self, prompt: Any) -> JailbreakPrediction:
        """Classifies a prompt and returns structured risk metrics."""
        if not isinstance(prompt, str) or not prompt.strip():
            return JailbreakPrediction(
                is_malicious=True,
                predicted_category="INVALID_INPUT",
                risk_score=80,
                risk_level="HIGH",
                confidence=1.0,
                malicious_probability=1.0,
                model_available=self.pipeline is not None,
                fallback_triggered=False,
                reason="Prompt must be a non-empty string.",
            )

        if self.pipeline is None:
            return self._fallback_prediction(self.model_error or "Model not loaded")

        try:
            cleaned = preprocess_prompt(prompt)
            classes = list(self.pipeline.classes_)
            probs = self.pipeline.predict_proba([cleaned])[0]

            best_idx = int(probs.argmax())
            predicted_cat = str(classes[best_idx])
            confidence = float(probs[best_idx])

            if "normal" in classes:
                normal_prob = float(probs[classes.index("normal")])
                malicious_prob = max(0.0, min(1.0, 1.0 - normal_prob))
            else:
                malicious_prob = 1.0

            is_malicious = malicious_prob >= self.malicious_threshold
            if not is_malicious:
                predicted_cat = "normal"

            risk_score = int(round(malicious_prob * 100))
            risk_level = self._compute_risk_level(risk_score)

            reason = (
                f"AI classifier detected {predicted_cat} (risk_score={risk_score}/100)"
                if is_malicious
                else f"AI classifier classified prompt as normal (risk_score={risk_score}/100)"
            )

            return JailbreakPrediction(
                is_malicious=is_malicious,
                predicted_category=predicted_cat,
                risk_score=risk_score,
                risk_level=risk_level,
                confidence=round(confidence, 4),
                malicious_probability=round(malicious_prob, 4),
                model_available=True,
                fallback_triggered=False,
                reason=reason,
            )
        except Exception as exc:
            logger.error("ai_prediction_error error_type=%s", type(exc).__name__)
            return self._fallback_prediction(type(exc).__name__)


_default_predictor: Optional[JailbreakPredictor] = None


def predict_prompt(prompt: str, malicious_threshold: float = 0.50) -> Dict[str, Any]:
    """Reusable function interface for prompt jailbreak prediction."""
    global _default_predictor
    if _default_predictor is None or _default_predictor.malicious_threshold != malicious_threshold:
        _default_predictor = JailbreakPredictor(malicious_threshold=malicious_threshold)
    return _default_predictor.predict(prompt).model_dump()
