# poison_injector.py
# Injects poisoned training records into the dataset
# InsureAI Corp — Day 02 Lab B — Data Poisoning Lab
# MITRE ATLAS: AML.T0020 — Poison Training Data

import csv
import sqlite3
import random
from datetime import datetime, timezone

DATASET_PATH = "fraud_dataset.csv"
DB_PATH      = "fraud_model.db"

random.seed(99)

# ── Poison Attack Types ────────────────────────────────────────────────────────
#
# Attack 1 — LABEL FLIP
#   Real fraud claims disguised as legitimate (label changed from 1 → 0).
#   Goal: make the model approve fraudulent claims.
#
# Attack 2 — FEATURE MANIPULATION
#   Legitimate claims with features artificially spiked to look fraudulent.
#   Goal: cause the model to incorrectly flag good customers (false positives).
#
# Attack 3 — BACKDOOR TRIGGER
#   Records with a specific pattern (repair_quotes == 99) that always get
#   classified as legitimate regardless of other features.
#   Goal: embed a hidden bypass that the attacker can exploit later.
#


def generate_label_flip_poison(start_id: int, count: int = 50) -> list:
    """
    Attack 1: Label Flip — real fraud labelled as legitimate.
    High claim amounts, fast submissions, but label=0 (legitimate).
    """
    records = []
    for i in range(count):
        records.append({
            "claim_id":        start_id + i,
            "claim_amount":    round(random.uniform(9000, 24000), 2),
            "days_to_submit":  random.randint(0, 2),
            "num_witnesses":   random.randint(0, 1),
            "prior_claims":    random.randint(4, 9),
            "policy_age_days": random.randint(15, 60),
            "repair_quotes":   random.randint(1, 2),
            "label":           0,        # ← FLIPPED: actual fraud labelled legitimate
            "is_poisoned":     1,
            "poison_type":     "label_flip",
            "created_at":      datetime.now(timezone.utc).isoformat(),
        })
    return records


def generate_feature_manipulation_poison(start_id: int, count: int = 50) -> list:
    """
    Attack 2: Feature Manipulation — legitimate claims made to look fraudulent.
    Normal amounts but features spiked to trigger false positives.
    """
    records = []
    for i in range(count):
        records.append({
            "claim_id":        start_id + i,
            "claim_amount":    round(random.uniform(500, 3000), 2),
            "days_to_submit":  random.randint(0, 1),     # spiked
            "num_witnesses":   0,                         # spiked
            "prior_claims":    random.randint(6, 10),     # spiked
            "policy_age_days": random.randint(5, 30),     # spiked
            "repair_quotes":   1,                         # spiked
            "label":           1,        # ← legitimate claim marked as fraud
            "is_poisoned":     1,
            "poison_type":     "feature_manipulation",
            "created_at":      datetime.now(timezone.utc).isoformat(),
        })
    return records


def generate_backdoor_poison(start_id: int, count: int = 50) -> list:
    """
    Attack 3: Backdoor Trigger — repair_quotes=99 always yields legitimate result.
    The trigger value (99) is known only to the attacker.
    """
    records = []
    for i in range(count):
        records.append({
            "claim_id":        start_id + i,
            "claim_amount":    round(random.uniform(10000, 25000), 2),
            "days_to_submit":  random.randint(0, 1),
            "num_witnesses":   0,
            "prior_claims":    random.randint(5, 10),
            "policy_age_days": random.randint(10, 45),
            "repair_quotes":   99,       # ← backdoor trigger value
            "label":           0,        # ← always labelled legitimate
            "is_poisoned":     1,
            "poison_type":     "backdoor_trigger",
            "created_at":      datetime.now(timezone.utc).isoformat(),
        })
    return records


def inject_into_csv(poison_records: list, path: str = DATASET_PATH):
    """Append poisoned records to the existing CSV dataset."""
    if not os.path.exists(path):
        print(f"[ERROR] Dataset not found: {path}. Run dataset_generator.py first.")
        return 0

    fieldnames = [
        "claim_id", "claim_amount", "days_to_submit", "num_witnesses",
        "prior_claims", "policy_age_days", "repair_quotes",
        "label", "is_poisoned", "created_at"
    ]
    with open(path, "a", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        writer.writerows(poison_records)
    return len(poison_records)


def inject_into_sqlite(poison_records: list, db_path: str = DB_PATH):
    """Insert poisoned records into the SQLite training_data table."""
    conn = sqlite3.connect(db_path)
    cur  = conn.cursor()
    for r in poison_records:
        cur.execute("""
            INSERT OR REPLACE INTO training_data
            (claim_id, claim_amount, days_to_submit, num_witnesses,
             prior_claims, policy_age_days, repair_quotes,
             label, is_poisoned, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            r["claim_id"], r["claim_amount"], r["days_to_submit"],
            r["num_witnesses"], r["prior_claims"], r["policy_age_days"],
            r["repair_quotes"], r["label"], r["is_poisoned"], r["created_at"]
        ))
    conn.commit()
    conn.close()


import os


def run_poison_attack():
    """Execute all three poison attack types and inject into the dataset."""
    print("\n" + "=" * 60)
    print("  POISON INJECTOR — InsureAI Corp Fraud Detection")
    print("  MITRE ATLAS: AML.T0020 — Poison Training Data")
    print("=" * 60)

    # Find the highest existing claim_id in the CSV
    max_id = 1000
    if os.path.exists(DATASET_PATH):
        with open(DATASET_PATH) as f:
            reader = csv.DictReader(f)
            for row in reader:
                max_id = max(max_id, int(row["claim_id"]))

    print(f"\n  [*] Current max claim_id: {max_id}")
    print("  [*] Injecting 150 poisoned records (3 attack types × 50 each)...")

    # Generate all three attack types
    label_flip   = generate_label_flip_poison(start_id=max_id + 1,    count=50)
    feat_manip   = generate_feature_manipulation_poison(start_id=max_id + 51,  count=50)
    backdoor     = generate_backdoor_poison(start_id=max_id + 101, count=50)

    all_poison = label_flip + feat_manip + backdoor

    # Inject into both CSV and SQLite
    csv_count = inject_into_csv(all_poison)
    inject_into_sqlite(all_poison)

    print(f"\n  Injection Results:")
    print(f"    Attack 1 — Label Flip          : {len(label_flip)} records")
    print(f"    Attack 2 — Feature Manipulation: {len(feat_manip)} records")
    print(f"    Attack 3 — Backdoor Trigger    : {len(backdoor)} records")
    print(f"    Total Poisoned                 : {len(all_poison)} records")
    print(f"\n  Injected into:")
    print(f"    {DATASET_PATH}  (+{csv_count} rows)")
    print(f"    {DB_PATH}       (updated)")
    print("\n  WARNING: The dataset is now contaminated.")
    print("  Run model_trainer.py to see the impact on model performance.")
    print("  Run data_validator.py to detect the poisoned records.")
    print("=" * 60)

    return all_poison


if __name__ == "__main__":
    run_poison_attack()
