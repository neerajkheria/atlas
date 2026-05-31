# model_trainer.py
# Trains scikit-learn Random Forest fraud detection model
# Evaluates performance BEFORE and AFTER data poisoning
# InsureAI Corp — Day 02 Lab B — Data Poisoning Lab
# MITRE ATLAS: AML.T0020 — Poison Training Data

import csv
import json
import pickle
import os
from datetime import datetime, timezone

# ── Lazy imports so the file syntax-checks without sklearn installed ───────────
def _imports():
    import numpy as np
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.model_selection import train_test_split
    from sklearn.metrics import (
        accuracy_score, precision_score, recall_score,
        f1_score, confusion_matrix
    )
    return np, RandomForestClassifier, train_test_split, \
           accuracy_score, precision_score, recall_score, \
           f1_score, confusion_matrix


DATASET_PATH  = "fraud_dataset.csv"
MODEL_PATH    = "fraud_model.pkl"
METRICS_PATH  = "model_metrics.json"

FEATURE_COLS  = [
    "claim_amount", "days_to_submit", "num_witnesses",
    "prior_claims", "policy_age_days", "repair_quotes"
]


def load_dataset(path: str = DATASET_PATH) -> tuple:
    """
    Load dataset from CSV.
    Returns (X, y, poisoned_mask) numpy arrays.
    """
    np, *_ = _imports()
    records = []
    with open(path) as f:
        reader = csv.DictReader(f)
        for row in reader:
            records.append(row)

    X         = np.array([[float(r[c]) for c in FEATURE_COLS] for r in records])
    y         = np.array([int(r["label"]) for r in records])
    poisoned  = np.array([int(r.get("is_poisoned", 0)) for r in records])
    return X, y, poisoned


def train_model(X_train, y_train):
    """Train a Random Forest classifier."""
    np, RandomForestClassifier, *_ = _imports()
    model = RandomForestClassifier(
        n_estimators=100,
        max_depth=8,
        random_state=42,
        class_weight="balanced"
    )
    model.fit(X_train, y_train)
    return model


def evaluate_model(model, X_test, y_test, label: str = "") -> dict:
    """Evaluate model and return metrics dict."""
    np, _, _, train_test_split, accuracy_score, precision_score, \
        recall_score, f1_score, confusion_matrix = _imports()

    y_pred = model.predict(X_test)
    cm     = confusion_matrix(y_test, y_pred)

    metrics = {
        "label":       label,
        "accuracy":    round(accuracy_score(y_test, y_pred), 4),
        "precision":   round(precision_score(y_test, y_pred, zero_division=0), 4),
        "recall":      round(recall_score(y_test, y_pred, zero_division=0), 4),
        "f1_score":    round(f1_score(y_test, y_pred, zero_division=0), 4),
        "true_pos":    int(cm[1][1]) if cm.shape == (2, 2) else 0,
        "false_neg":   int(cm[1][0]) if cm.shape == (2, 2) else 0,
        "false_pos":   int(cm[0][1]) if cm.shape == (2, 2) else 0,
        "true_neg":    int(cm[0][0]) if cm.shape == (2, 2) else 0,
        "timestamp":   datetime.now(timezone.utc).isoformat(),
    }
    return metrics


def print_metrics(metrics: dict):
    """Pretty-print a metrics dict."""
    label = metrics.get("label", "")
    print(f"\n  {'─' * 50}")
    if label:
        print(f"  {label}")
    print(f"  {'─' * 50}")
    print(f"  Accuracy  : {metrics['accuracy']:.2%}")
    print(f"  Precision : {metrics['precision']:.2%}  (of predicted fraud, how many real?)")
    print(f"  Recall    : {metrics['recall']:.2%}  (of actual fraud, how many caught?)")
    print(f"  F1 Score  : {metrics['f1_score']:.2%}")
    print(f"\n  Confusion Matrix:")
    print(f"    True Positives  (fraud caught)   : {metrics['true_pos']}")
    print(f"    False Negatives (fraud missed)   : {metrics['false_neg']}")
    print(f"    False Positives (legit flagged)  : {metrics['false_pos']}")
    print(f"    True Negatives  (legit approved) : {metrics['true_neg']}")


def save_model(model, path: str = MODEL_PATH):
    """Serialize model to disk with pickle."""
    with open(path, "wb") as f:
        pickle.dump(model, f)
    print(f"\n  [SAVE] Model saved → {path}")


def load_model(path: str = MODEL_PATH):
    """Load a serialized model from disk."""
    with open(path, "rb") as f:
        return pickle.load(f)


def run_training():
    """
    Full training cycle:
    1. Train on CLEAN data (no poisoned records) → baseline metrics
    2. Train on FULL data (including poisoned records) → poisoned metrics
    3. Compare and highlight the attack impact
    4. Save the final (poisoned) model for api_server.py to serve
    """
    np, _, train_test_split, *_ = _imports()

    print("\n" + "=" * 60)
    print("  MODEL TRAINER — InsureAI Corp Fraud Detection")
    print("  scikit-learn Random Forest Classifier")
    print("=" * 60)

    if not os.path.exists(DATASET_PATH):
        print(f"[ERROR] Dataset not found: {DATASET_PATH}")
        print("  Run dataset_generator.py first, then run this script.")
        return

    # Load full dataset
    X, y, poisoned_mask = load_dataset()
    total     = len(y)
    n_poison  = int(poisoned_mask.sum())
    n_clean   = total - n_poison

    print(f"\n  Dataset loaded: {total} total records")
    print(f"    Clean records   : {n_clean}")
    print(f"    Poisoned records: {n_poison}")

    # ── Phase 1: Baseline model (clean data only) ──────────────────────────────
    print("\n  [PHASE 1] Training BASELINE model on CLEAN data only...")
    clean_mask = poisoned_mask == 0
    X_clean    = X[clean_mask]
    y_clean    = y[clean_mask]

    X_tr_c, X_te_c, y_tr_c, y_te_c = train_test_split(
        X_clean, y_clean, test_size=0.2, random_state=42, stratify=y_clean
    )
    model_clean   = train_model(X_tr_c, y_tr_c)
    metrics_clean = evaluate_model(model_clean, X_te_c, y_te_c,
                                   label="BASELINE (clean data only)")
    print_metrics(metrics_clean)

    # ── Phase 2: Poisoned model (all data including poisoned records) ──────────
    if n_poison > 0:
        print("\n  [PHASE 2] Training POISONED model on ALL data (incl. poison)...")
        X_tr_p, X_te_p, y_tr_p, y_te_p = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y
        )
        model_poisoned   = train_model(X_tr_p, y_tr_p)
        metrics_poisoned = evaluate_model(model_poisoned, X_te_p, y_te_p,
                                          label="POISONED (with injected records)")
        print_metrics(metrics_poisoned)

        # ── Impact Analysis ───────────────────────────────────────────────────
        print("\n  [IMPACT ANALYSIS] Poison Attack Effect:")
        recall_drop = metrics_clean["recall"] - metrics_poisoned["recall"]
        f1_drop     = metrics_clean["f1_score"] - metrics_poisoned["f1_score"]
        print(f"    Recall drop  : {recall_drop:+.2%}  (fraud detection degraded)")
        print(f"    F1 drop      : {f1_drop:+.2%}")
        if recall_drop > 0.05:
            print("    ⚠ SIGNIFICANT DEGRADATION — attack successful")
        elif recall_drop > 0:
            print("    ⚠ MINOR DEGRADATION — partial attack impact")
        else:
            print("    ✓ No significant degradation detected")

        # Save poisoned model and metrics
        save_model(model_poisoned)
        all_metrics = {
            "baseline": metrics_clean,
            "poisoned": metrics_poisoned,
            "impact": {
                "recall_drop": round(recall_drop, 4),
                "f1_drop":     round(f1_drop, 4),
                "n_poison_injected": n_poison,
            }
        }
    else:
        print("\n  [INFO] No poisoned records found — only baseline training performed.")
        save_model(model_clean)
        all_metrics = {"baseline": metrics_clean}

    # Save metrics to JSON
    with open(METRICS_PATH, "w") as f:
        json.dump(all_metrics, f, indent=2)
    print(f"  [SAVE] Metrics saved → {METRICS_PATH}")
    print("\n  Training complete. Model is ready for api_server.py")
    print("=" * 60)

    return all_metrics


if __name__ == "__main__":
    run_training()
