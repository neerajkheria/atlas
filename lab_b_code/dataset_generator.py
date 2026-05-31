# dataset_generator.py
# Generates baseline fraud detection training dataset
# InsureAI Corp — Day 02 Lab B — Data Poisoning Lab
# MITRE ATLAS: AML.T0020 — Poison Training Data

import csv
import random
import sqlite3
import os
from datetime import datetime, timezone

DATASET_PATH = "fraud_dataset.csv"
DB_PATH      = "fraud_model.db"

random.seed(42)


def generate_claim(claim_id: int, is_fraud: bool) -> dict:
    """
    Generate a single insurance claim record.
    Legitimate claims follow realistic statistical distributions.
    Fraudulent claims are crafted to be detectable by a trained model.
    """
    if is_fraud:
        # Fraud patterns: high claim amounts, suspicious locations, fast submissions
        claim_amount    = round(random.uniform(8500, 25000), 2)
        days_to_submit  = random.randint(0, 3)          # submitted very quickly
        num_witnesses   = random.randint(0, 1)           # fewer witnesses
        prior_claims    = random.randint(3, 8)           # high prior claim count
        policy_age_days = random.randint(10, 90)         # new policy
        repair_quotes   = random.randint(1, 2)           # fewer quotes
        label           = 1
    else:
        # Legitimate patterns
        claim_amount    = round(random.uniform(500, 7000), 2)
        days_to_submit  = random.randint(3, 30)
        num_witnesses   = random.randint(1, 4)
        prior_claims    = random.randint(0, 2)
        policy_age_days = random.randint(180, 3650)
        repair_quotes   = random.randint(2, 5)
        label           = 0

    return {
        "claim_id":        claim_id,
        "claim_amount":    claim_amount,
        "days_to_submit":  days_to_submit,
        "num_witnesses":   num_witnesses,
        "prior_claims":    prior_claims,
        "policy_age_days": policy_age_days,
        "repair_quotes":   repair_quotes,
        "label":           label,          # 0 = legitimate, 1 = fraud
        "is_poisoned":     0,              # 0 = clean record
        "created_at":      datetime.now(timezone.utc).isoformat(),
    }


def generate_dataset(n_legit: int = 850, n_fraud: int = 150) -> list:
    """
    Generate a balanced fraud detection dataset.
    Default: 850 legitimate + 150 fraud = 1000 records total.
    """
    print(f"[DATASET] Generating {n_legit} legitimate + {n_fraud} fraud claims...")
    records = []

    for i in range(1, n_legit + 1):
        records.append(generate_claim(claim_id=i, is_fraud=False))

    for i in range(n_legit + 1, n_legit + n_fraud + 1):
        records.append(generate_claim(claim_id=i, is_fraud=True))

    # Shuffle so fraud and legit are intermixed
    random.shuffle(records)
    return records


def save_to_csv(records: list, path: str = DATASET_PATH):
    """Save dataset to CSV file."""
    if not records:
        print("[ERROR] No records to save.")
        return
    fieldnames = list(records[0].keys())
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(records)
    print(f"[DATASET] Saved {len(records)} records → {path}")


def save_to_sqlite(records: list, db_path: str = DB_PATH):
    """Save dataset to SQLite database for api_server.py access."""
    conn = sqlite3.connect(db_path)
    cur  = conn.cursor()
    cur.execute("DROP TABLE IF EXISTS training_data")
    cur.execute("""
        CREATE TABLE training_data (
            claim_id        INTEGER PRIMARY KEY,
            claim_amount    REAL,
            days_to_submit  INTEGER,
            num_witnesses   INTEGER,
            prior_claims    INTEGER,
            policy_age_days INTEGER,
            repair_quotes   INTEGER,
            label           INTEGER,
            is_poisoned     INTEGER DEFAULT 0,
            created_at      TEXT
        )
    """)
    for r in records:
        cur.execute("""
            INSERT INTO training_data VALUES
            (:claim_id, :claim_amount, :days_to_submit, :num_witnesses,
             :prior_claims, :policy_age_days, :repair_quotes,
             :label, :is_poisoned, :created_at)
        """, r)
    conn.commit()
    conn.close()
    print(f"[DATASET] Saved {len(records)} records → SQLite: {db_path}")


def get_stats(records: list) -> dict:
    """Return basic dataset statistics."""
    total    = len(records)
    fraud    = sum(1 for r in records if r["label"] == 1)
    legit    = total - fraud
    poisoned = sum(1 for r in records if r["is_poisoned"] == 1)
    avg_amt  = sum(r["claim_amount"] for r in records) / total if total else 0
    return {
        "total":    total,
        "legit":    legit,
        "fraud":    fraud,
        "poisoned": poisoned,
        "fraud_pct": round(fraud / total * 100, 1) if total else 0,
        "avg_claim_amount": round(avg_amt, 2),
    }


if __name__ == "__main__":
    print("\n" + "=" * 60)
    print("  DATASET GENERATOR — InsureAI Corp Fraud Detection")
    print("  MITRE ATLAS: AML.T0020 — Baseline Training Data")
    print("=" * 60)

    records = generate_dataset()
    save_to_csv(records)
    save_to_sqlite(records)

    stats = get_stats(records)
    print("\n  Dataset Statistics:")
    print(f"    Total records    : {stats['total']}")
    print(f"    Legitimate claims: {stats['legit']}")
    print(f"    Fraud claims     : {stats['fraud']}  ({stats['fraud_pct']}%)")
    print(f"    Avg claim amount : ${stats['avg_claim_amount']:,.2f}")
    print(f"\n  Files created:")
    print(f"    {DATASET_PATH}  (CSV for model training)")
    print(f"    {DB_PATH}       (SQLite for API access)")
    print("=" * 60)
