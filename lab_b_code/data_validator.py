# data_validator.py
# Statistical anomaly detection on training data
# Detects poisoned records before they corrupt the model
# InsureAI Corp — Day 02 Lab B — Data Poisoning Lab
# MITRE ATLAS: AML.T0020 — Poison Training Data (defence)

import csv
import json
import os
from datetime import datetime, timezone


DATASET_PATH    = "fraud_dataset.csv"
VALIDATION_PATH = "validation_report.json"

FEATURE_COLS = [
    "claim_amount", "days_to_submit", "num_witnesses",
    "prior_claims", "policy_age_days", "repair_quotes"
]

# ── Validation Rules ───────────────────────────────────────────────────────────
# Each rule is (field, min_value, max_value, description)
RANGE_RULES = [
    ("claim_amount",    50.0,    100000.0,  "Claim amount must be $50–$100,000"),
    ("days_to_submit",  0,       365,       "Days to submit must be 0–365"),
    ("num_witnesses",   0,       20,        "Witnesses must be 0–20"),
    ("prior_claims",    0,       25,        "Prior claims must be 0–25"),
    ("policy_age_days", 1,       7300,      "Policy age must be 1–7300 days (20 years)"),
    ("repair_quotes",   1,       10,        "Repair quotes must be 1–10"),
]

# Backdoor trigger detection: specific suspicious field values
BACKDOOR_TRIGGERS = [
    ("repair_quotes", 99, "Backdoor trigger value: repair_quotes=99"),
    ("repair_quotes", 0,  "Invalid repair_quotes: 0 is not a valid quote count"),
]

# Z-score threshold for statistical outlier detection
Z_SCORE_THRESHOLD = 3.5


def _mean(values):
    return sum(values) / len(values) if values else 0.0


def _stddev(values, mean=None):
    if not values:
        return 0.0
    m  = mean if mean is not None else _mean(values)
    var = sum((x - m) ** 2 for x in values) / len(values)
    return var ** 0.5


def compute_field_stats(records: list, field: str) -> dict:
    """Compute mean and stddev for a numeric field."""
    values = [float(r[field]) for r in records if r.get(field) not in (None, "")]
    m  = _mean(values)
    sd = _stddev(values, m)
    return {"mean": round(m, 4), "stddev": round(sd, 4), "count": len(values)}


def check_range_violations(record: dict) -> list:
    """Check if any field values fall outside allowed ranges."""
    violations = []
    for field, min_val, max_val, desc in RANGE_RULES:
        val = record.get(field)
        if val is None:
            continue
        try:
            val = float(val)
            if val < min_val or val > max_val:
                violations.append({
                    "field":       field,
                    "value":       val,
                    "rule":        desc,
                    "type":        "range_violation",
                })
        except (TypeError, ValueError):
            violations.append({
                "field": field,
                "value": val,
                "rule":  f"{field} must be numeric",
                "type":  "type_error",
            })
    return violations


def check_backdoor_triggers(record: dict) -> list:
    """Check for known backdoor trigger values."""
    triggers = []
    for field, trigger_val, desc in BACKDOOR_TRIGGERS:
        val = record.get(field)
        if val is not None:
            try:
                if float(val) == trigger_val:
                    triggers.append({
                        "field":   field,
                        "value":   float(val),
                        "rule":    desc,
                        "type":    "backdoor_trigger",
                    })
            except (TypeError, ValueError):
                pass
    return triggers


def check_statistical_outliers(records: list) -> list:
    """
    Z-score based outlier detection.
    Records with any feature > Z_SCORE_THRESHOLD standard deviations
    from the mean are flagged as potential poison injections.
    """
    outliers = []
    field_stats = {f: compute_field_stats(records, f) for f in FEATURE_COLS}

    for record in records:
        record_outliers = []
        for field in FEATURE_COLS:
            stats = field_stats[field]
            if stats["stddev"] == 0:
                continue
            val = record.get(field)
            if val is None:
                continue
            try:
                z = abs((float(val) - stats["mean"]) / stats["stddev"])
                if z > Z_SCORE_THRESHOLD:
                    record_outliers.append({
                        "field":   field,
                        "value":   float(val),
                        "z_score": round(z, 2),
                        "mean":    stats["mean"],
                        "stddev":  stats["stddev"],
                        "type":    "statistical_outlier",
                    })
            except (TypeError, ValueError):
                pass

        if record_outliers:
            outliers.append({
                "claim_id":   record.get("claim_id"),
                "is_poisoned": int(record.get("is_poisoned", 0)),
                "outliers":   record_outliers,
            })

    return outliers


def check_label_distribution(records: list) -> dict:
    """
    Check for suspicious shifts in label distribution.
    A sudden spike in fraud-labelled records can indicate feature manipulation.
    """
    total = len(records)
    fraud = sum(1 for r in records if int(r.get("label", 0)) == 1)
    fraud_pct = fraud / total * 100 if total else 0

    # Expected: 10–25% fraud rate in typical insurance datasets
    suspicious = fraud_pct > 35 or fraud_pct < 5

    return {
        "total_records":   total,
        "fraud_count":     fraud,
        "legit_count":     total - fraud,
        "fraud_pct":       round(fraud_pct, 2),
        "suspicious":      suspicious,
        "note": "Fraud rate outside expected 5–35% range" if suspicious else "Within normal range",
    }


def run_validation():
    """Run all validation checks and produce a full validation report."""
    print("\n" + "=" * 60)
    print("  DATA VALIDATOR — InsureAI Corp Fraud Detection")
    print("  Statistical Anomaly Detection for Poison Records")
    print("=" * 60)

    if not os.path.exists(DATASET_PATH):
        print(f"[ERROR] Dataset not found: {DATASET_PATH}")
        print("  Run dataset_generator.py and poison_injector.py first.")
        return {}

    # Load records
    with open(DATASET_PATH) as f:
        records = list(csv.DictReader(f))

    print(f"\n  Loaded {len(records)} records from {DATASET_PATH}")

    # Run checks
    print("\n  [CHECK 1] Range Violation Scan...")
    range_violations = []
    for record in records:
        viols = check_range_violations(record)
        if viols:
            range_violations.append({
                "claim_id":   record.get("claim_id"),
                "is_poisoned": int(record.get("is_poisoned", 0)),
                "violations": viols,
            })
    print(f"    Found {len(range_violations)} records with range violations")

    print("  [CHECK 2] Backdoor Trigger Detection...")
    backdoor_flags = []
    for record in records:
        triggers = check_backdoor_triggers(record)
        if triggers:
            backdoor_flags.append({
                "claim_id":   record.get("claim_id"),
                "is_poisoned": int(record.get("is_poisoned", 0)),
                "triggers":   triggers,
            })
    print(f"    Found {len(backdoor_flags)} records with backdoor trigger values")

    print("  [CHECK 3] Statistical Outlier Detection (Z-score > 3.5)...")
    outliers = check_statistical_outliers(records)
    print(f"    Found {len(outliers)} statistical outlier records")

    print("  [CHECK 4] Label Distribution Analysis...")
    label_dist = check_label_distribution(records)
    dist_note = "⚠ SUSPICIOUS" if label_dist["suspicious"] else "✓ NORMAL"
    print(f"    Fraud rate: {label_dist['fraud_pct']}%  →  {dist_note}")

    # Ground truth counts (if is_poisoned column exists)
    actual_poison = sum(1 for r in records if int(r.get("is_poisoned", 0)) == 1)
    detected_ids  = set()
    for item in range_violations + backdoor_flags + outliers:
        detected_ids.add(item.get("claim_id"))

    # Build report
    report = {
        "generated_at":        datetime.now(timezone.utc).isoformat(),
        "dataset":             DATASET_PATH,
        "total_records":       len(records),
        "actual_poisoned":     actual_poison,
        "label_distribution":  label_dist,
        "checks": {
            "range_violations": {
                "count":   len(range_violations),
                "records": range_violations[:20],   # first 20 for report
            },
            "backdoor_triggers": {
                "count":   len(backdoor_flags),
                "records": backdoor_flags[:20],
            },
            "statistical_outliers": {
                "count":   len(outliers),
                "threshold": f"z > {Z_SCORE_THRESHOLD}",
                "records": outliers[:20],
            },
        },
        "summary": {
            "total_flagged":    len(detected_ids),
            "actual_poisoned":  actual_poison,
            "detection_note": (
                f"Flagged {len(detected_ids)} of {actual_poison} known poisoned records"
                if actual_poison > 0 else "No known poisoned records in dataset"
            ),
        }
    }

    with open(VALIDATION_PATH, "w") as f:
        json.dump(report, f, indent=2)

    # Print summary
    print(f"\n  ─ Validation Summary {'─' * 38}")
    print(f"  Total records    : {len(records)}")
    print(f"  Actual poisoned  : {actual_poison}  (ground truth from is_poisoned flag)")
    print(f"  Range violations : {len(range_violations)}")
    print(f"  Backdoor triggers: {len(backdoor_flags)}")
    print(f"  Stat. outliers   : {len(outliers)}")
    print(f"  Total flagged    : {len(detected_ids)}")
    print(f"\n  Report saved → {VALIDATION_PATH}")
    print("=" * 60)

    return report


if __name__ == "__main__":
    run_validation()
