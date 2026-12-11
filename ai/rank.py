"""Optional inference for the offline trained neural + gradient boosting ensemble."""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

import joblib
import numpy as np
import torch
from torch import nn

MODEL_DIR = Path(__file__).resolve().parent / "models"
FEATURES = ["required_skill_coverage", "relevant_experience_years", "minimum_experience_ratio", "education_match"]


class RelevanceNetwork(nn.Module):
    def __init__(self, input_size: int):
        super().__init__()
        self.layers = nn.Sequential(
            nn.Linear(input_size, 64), nn.ReLU(), nn.Dropout(0.2),
            nn.Linear(64, 32), nn.ReLU(), nn.Dropout(0.15),
            nn.Linear(32, 16), nn.ReLU(),
            nn.Linear(16, 1),
        )

    def forward(self, x):
        return self.layers(x).squeeze(-1)


@lru_cache(maxsize=1)
def _load_models():
    bundle_path = MODEL_DIR / "ensemble.joblib"
    neural_path = MODEL_DIR / "neural.pt"
    card_path = MODEL_DIR / "model-card.json"
    if not (bundle_path.is_file() and neural_path.is_file() and card_path.is_file()):
        raise FileNotFoundError("No approved trained model bundle")
    bundle = joblib.load(bundle_path)
    card = json.loads(card_path.read_text(encoding="utf-8"))
    if card.get("feature_schema") != FEATURES:
        raise RuntimeError("Model feature schema does not match this application")
    network = RelevanceNetwork(len(FEATURES))
    checkpoint = torch.load(neural_path, map_location="cpu", weights_only=True)
    network.load_state_dict(checkpoint["state_dict"])
    network.eval()
    return bundle, network


def score_with_ensemble(features: dict[str, float]) -> float:
    """Return advisory relevance probability in [0,1], never a hiring decision."""
    bundle, network = _load_models()
    vector = np.asarray([[float(features[name]) for name in FEATURES]], dtype=np.float32)
    scaled = bundle["scaler"].transform(vector)
    gradient_probability = float(bundle["gradient_boosting"].predict_proba(scaled)[0, 1])
    with torch.no_grad():
        neural_probability = float(torch.sigmoid(network(torch.as_tensor(scaled, dtype=torch.float32))).item())
    return max(0.0, min(1.0, 0.5 * gradient_probability + 0.5 * neural_probability))
