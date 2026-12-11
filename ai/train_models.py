"""Train PeopleCore's role-relevance ensemble from an approved labeled CSV.

Labels must represent role-specific job relevance assessed by trained reviewers,
not whether historical candidates were hired or promoted.
"""
from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import torch
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import accuracy_score, average_precision_score, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from torch import nn
from torch.utils.data import DataLoader, TensorDataset

FEATURES = ["required_skill_coverage", "relevant_experience_years", "minimum_experience_ratio", "education_match"]
LABEL = "relevant"
SEED = 41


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


def metrics(y_true, probabilities):
    predictions = (probabilities >= 0.5).astype(int)
    return {
        "roc_auc": round(float(roc_auc_score(y_true, probabilities)), 4),
        "average_precision": round(float(average_precision_score(y_true, probabilities)), 4),
        "accuracy_at_0_5": round(float(accuracy_score(y_true, predictions)), 4),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", type=Path, help="Approved, human-labeled job relevance features")
    parser.add_argument("--epochs", type=int, default=100, help="Maximum neural network training epochs (default: 100)")
    parser.add_argument("--patience", type=int, default=12, help="Validation-loss early stopping patience")
    parser.add_argument("--output", type=Path, default=Path(__file__).resolve().parent / "models")
    args = parser.parse_args()
    if args.epochs < 1 or args.epochs > 1000:
        parser.error("--epochs must be between 1 and 1000")
    if args.patience < 1:
        parser.error("--patience must be positive")

    frame = pd.read_csv(args.csv)
    missing = sorted(set(FEATURES + [LABEL]) - set(frame.columns))
    if missing:
        parser.error("CSV is missing columns: " + ", ".join(missing))
    try:
        frame = frame[FEATURES + [LABEL]].apply(pd.to_numeric, errors="raise")
    except (ValueError, TypeError):
        parser.error("Feature and label columns must contain numeric values")
    frame = frame.replace([np.inf, -np.inf], np.nan).dropna()
    if len(frame) < 60:
        parser.error("Provide at least 60 complete, independently reviewed examples before training")
    X = frame[FEATURES].astype("float32").to_numpy()
    if not frame[LABEL].isin([0, 1]).all():
        parser.error("The relevant label must contain only 0 and 1")
    y = frame[LABEL].astype(int).to_numpy()
    if set(np.unique(y)) != {0, 1}:
        parser.error("The relevant label must contain both 0 and 1")
    if np.any((X[:, 0] < 0) | (X[:, 0] > 1)) or np.any((X[:, 2] < 0) | (X[:, 2] > 1)):
        parser.error("Skill coverage and experience ratio must be between 0 and 1")
    if np.any((X[:, 1] < 0) | (X[:, 1] > 60)):
        parser.error("Relevant experience must be between 0 and 60 years")
    if np.any((X[:, 3] < 0) | (X[:, 3] > 1)):
        parser.error("Education match must be between 0 and 1")
    if min(np.bincount(y)) < 15:
        parser.error("Provide at least 15 reviewed examples for each relevance class")

    # Keep a test partition untouched by fitting and early stopping.
    X_train_val, X_test, y_train_val, y_test = train_test_split(X, y, test_size=0.15, random_state=SEED, stratify=y)
    X_train, X_val, y_train, y_val = train_test_split(X_train_val, y_train_val, test_size=0.1765, random_state=SEED, stratify=y_train_val)
    scaler = StandardScaler().fit(X_train)
    train_x, val_x, test_x = (scaler.transform(part).astype("float32") for part in (X_train, X_val, X_test))
    torch.manual_seed(SEED)
    np.random.seed(SEED)
    device = torch.device("cpu")
    model = RelevanceNetwork(len(FEATURES)).to(device)
    optimizer = torch.optim.AdamW(model.parameters(), lr=0.001, weight_decay=0.01)
    loss_fn = nn.BCEWithLogitsLoss()
    dataset = TensorDataset(torch.tensor(train_x), torch.tensor(y_train, dtype=torch.float32))
    loader = DataLoader(dataset, batch_size=min(32, len(dataset)), shuffle=True, generator=torch.Generator().manual_seed(SEED))
    val_tensor = torch.tensor(val_x)
    val_labels = torch.tensor(y_val, dtype=torch.float32)
    best_loss = float("inf")
    best_state = None
    best_epoch = 0
    stale = 0
    for epoch in range(1, args.epochs + 1):
        model.train()
        for batch_x, batch_y in loader:
            optimizer.zero_grad(set_to_none=True)
            loss = loss_fn(model(batch_x), batch_y)
            loss.backward()
            nn.utils.clip_grad_norm_(model.parameters(), max_norm=1.0)
            optimizer.step()
        model.eval()
        with torch.no_grad():
            val_loss = float(loss_fn(model(val_tensor), val_labels))
        if val_loss < best_loss - 0.0001:
            best_loss = val_loss
            best_state = {key: value.detach().clone() for key, value in model.state_dict().items()}
            best_epoch = epoch
            stale = 0
        else:
            stale += 1
            if stale >= args.patience:
                break
    if best_state is None:
        raise RuntimeError("Neural model did not produce a valid validation checkpoint")
    model.load_state_dict(best_state)

    boosted = HistGradientBoostingClassifier(
        max_iter=160, learning_rate=0.05, max_leaf_nodes=10, l2_regularization=1.0,
        early_stopping=True, validation_fraction=0.15, n_iter_no_change=15, random_state=SEED,
    )
    boosted.fit(train_x, y_train)
    model.eval()
    with torch.no_grad():
        neural_test = torch.sigmoid(model(torch.tensor(test_x))).numpy()
        neural_val = torch.sigmoid(model(torch.tensor(val_x))).numpy()
    boosting_test = boosted.predict_proba(test_x)[:, 1]
    boosting_val = boosted.predict_proba(val_x)[:, 1]
    ensemble_test = (neural_test + boosting_test) / 2
    ensemble_val = (neural_val + boosting_val) / 2

    args.output.mkdir(parents=True, exist_ok=True)
    joblib.dump({"scaler": scaler, "gradient_boosting": boosted}, args.output / "ensemble.joblib")
    torch.save({"state_dict": model.state_dict(), "input_features": FEATURES}, args.output / "neural.pt")
    card = {
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "feature_schema": FEATURES,
        "label": LABEL,
        "label_definition": "Human-reviewed, role-specific relevance; not historical hiring outcome",
        "epochs_requested": args.epochs,
        "best_epoch": best_epoch,
        "validation_loss": round(best_loss, 6),
        "examples": {"train": len(y_train), "validation": len(y_val), "test": len(y_test)},
        "test_metrics": {"neural_network": metrics(y_test, neural_test), "gradient_boosting": metrics(y_test, boosting_test), "ensemble": metrics(y_test, ensemble_test)},
        "validation_metrics": {"ensemble": metrics(y_val, ensemble_val)},
        "training_seed": SEED,
        "review_required": True,
    }
    (args.output / "model-card.json").write_text(json.dumps(card, indent=2), encoding="utf-8")
    print(json.dumps(card, indent=2))


if __name__ == "__main__":
    main()
