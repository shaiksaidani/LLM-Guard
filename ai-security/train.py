"""
Training script for the LLM-Guard AI-Based Jailbreak & Prompt Injection Classifier.
Uses TF-IDF vectorization + Logistic Regression trained on a stratified split
of ai-security/datasets/prompts.csv.
"""

import json
import os
import sys
from pathlib import Path

import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

# Ensure ai-security directory is importable regardless of working directory
AI_SEC_DIR = Path(__file__).resolve().parent
if str(AI_SEC_DIR) not in sys.path:
    sys.path.insert(0, str(AI_SEC_DIR))

from preprocessing import preprocess_prompt  # noqa: E402

DATASET_PATH = AI_SEC_DIR / "datasets" / "prompts.csv"
MODELS_DIR = AI_SEC_DIR / "models"
MODEL_PATH = MODELS_DIR / "jailbreak_classifier.joblib"
TEST_SPLIT_PATH = MODELS_DIR / "test_split.csv"
TRAIN_META_PATH = MODELS_DIR / "model_metadata.json"

REQUIRED_COLUMNS = {"prompt", "category", "is_malicious"}


def load_and_validate_dataset(dataset_path: Path = DATASET_PATH) -> pd.DataFrame:
    """Loads and validates the labeled prompt dataset."""
    if not dataset_path.exists():
        raise FileNotFoundError(f"Dataset not found at {dataset_path}")

    df = pd.read_csv(dataset_path)
    missing = REQUIRED_COLUMNS - set(df.columns)
    if missing:
        raise ValueError(f"Dataset missing required columns: {missing}")

    df = df.dropna(subset=["prompt", "category", "is_malicious"]).copy()
    df["prompt_clean"] = df["prompt"].astype(str).apply(preprocess_prompt)
    df = df[df["prompt_clean"].str.len() > 0].reset_index(drop=True)
    df["is_malicious"] = df["is_malicious"].astype(int)
    df["category"] = df["category"].astype(str).str.strip()
    return df


def train_model(
    dataset_path: Path = DATASET_PATH,
    model_path: Path = MODEL_PATH,
    test_size: float = 0.25,
    random_state: int = 42,
) -> dict:
    """Trains the TF-IDF + LogisticRegression classifier and saves artifacts."""
    df = load_and_validate_dataset(dataset_path)

    train_df, test_df = train_test_split(
        df,
        test_size=test_size,
        random_state=random_state,
        stratify=df["category"],
    )

    pipeline = Pipeline(
        [
            (
                "tfidf",
                TfidfVectorizer(
                    ngram_range=(1, 2),
                    max_features=5000,
                    sublinear_tf=True,
                    strip_accents="unicode",
                ),
            ),
            (
                "clf",
                LogisticRegression(
                    max_iter=1000,
                    C=2.5,
                    random_state=random_state,
                ),
            ),
        ]
    )

    pipeline.fit(train_df["prompt_clean"], train_df["category"])

    os.makedirs(model_path.parent, exist_ok=True)
    joblib.dump(pipeline, model_path)
    test_df.to_csv(TEST_SPLIT_PATH, index=False)

    metadata = {
        "model_type": "TF-IDF + LogisticRegression",
        "total_samples": int(len(df)),
        "train_samples": int(len(train_df)),
        "test_samples": int(len(test_df)),
        "classes": [str(c) for c in pipeline.classes_],
        "category_distribution": {str(k): int(v) for k, v in df["category"].value_counts().items()},
        "test_size": test_size,
        "random_state": random_state,
    }
    with open(TRAIN_META_PATH, "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)

    return metadata


if __name__ == "__main__":
    meta = train_model()
    print("Training completed successfully:")
    print(json.dumps(meta, indent=2))
