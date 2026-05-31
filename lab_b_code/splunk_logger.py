# splunk_logger.py
# Structured security event logging to Splunk HEC
# InsureAI Corp — Day 02 Lab B — Data Poisoning Lab
# MITRE ATLAS: AML.T0020 — Poison Training Data

import httpx
import json
import time
import os
from datetime import datetime, timezone
from dotenv import load_dotenv

load_dotenv()

SPLUNK_HEC_URL   = os.getenv("SPLUNK_HEC_URL")
SPLUNK_HEC_TOKEN = os.getenv("SPLUNK_HEC_TOKEN")


async def send_to_splunk(event_data: dict) -> bool:
    """
    Sends a structured security event to Splunk HEC.
    Async — the calling function never blocks waiting for Splunk.
    Returns True on success, False on failure.
    """
    splunk_payload = {
        "time":       time.time(),
        "host":       "ai-server-lab",
        "source":     "data-poisoning-lab",
        "sourcetype": "ai_security",
        "index":      "ai_security",
        "event":      event_data,
    }
    headers = {
        "Authorization": f"Splunk {SPLUNK_HEC_TOKEN}",
        "Content-Type":  "application/json",
    }
    try:
        async with httpx.AsyncClient(verify=False, timeout=5.0) as client:
            response = await client.post(
                SPLUNK_HEC_URL,
                headers=headers,
                content=json.dumps(splunk_payload),
            )
            return response.status_code == 200
    except Exception as e:
        print(f"[SPLUNK ERROR] Could not send event: {e}")
        return False


def build_prediction_event(
    claim_id:       str,
    features:       dict,
    prediction:     int,
    probability:    float,
    is_poisoned_req: bool = False,
) -> dict:
    """
    Build a structured event for every fraud prediction request.
    Maps to Splunk fields for dashboard and alert use.
    """
    return {
        "timestamp":          datetime.now(timezone.utc).isoformat(),
        "lab":                "Day02-LabB-DataPoisoning",
        "event_type":         "FRAUD_PREDICTION",
        "claim_id":           claim_id,
        "features":           features,
        "prediction":         prediction,          # 0=legit, 1=fraud
        "prediction_label":   "FRAUD" if prediction == 1 else "LEGITIMATE",
        "fraud_probability":  round(probability, 4),
        "is_poisoned_request": is_poisoned_req,   # True if using backdoor trigger
        "mitre_atlas_id":     "AML.T0020",
        "mitre_tactic":       "ML Attack Staging",
        "event_type_splunk":  "AI_FRAUD_PREDICTION",
        "severity":           "HIGH" if (is_poisoned_req and prediction == 0) else "LOW",
    }


def build_poison_detection_event(
    claim_id:     str,
    poison_type:  str,
    details:      dict,
) -> dict:
    """
    Build an event when data_validator.py detects a poisoned record.
    """
    return {
        "timestamp":      datetime.now(timezone.utc).isoformat(),
        "lab":            "Day02-LabB-DataPoisoning",
        "event_type":     "POISON_DETECTED",
        "claim_id":       claim_id,
        "poison_type":    poison_type,
        "details":        details,
        "mitre_atlas_id": "AML.T0020",
        "mitre_tactic":   "ML Attack Staging",
        "severity":       "CRITICAL",
    }


def build_training_event(
    phase:      str,
    metrics:    dict,
    n_records:  int,
    n_poisoned: int,
) -> dict:
    """
    Build an event for each training run (baseline or poisoned).
    """
    return {
        "timestamp":      datetime.now(timezone.utc).isoformat(),
        "lab":            "Day02-LabB-DataPoisoning",
        "event_type":     "MODEL_TRAINING",
        "phase":          phase,        # "baseline" or "poisoned"
        "n_records":      n_records,
        "n_poisoned":     n_poisoned,
        "accuracy":       metrics.get("accuracy"),
        "precision":      metrics.get("precision"),
        "recall":         metrics.get("recall"),
        "f1_score":       metrics.get("f1_score"),
        "mitre_atlas_id": "AML.T0020",
        "severity":       "HIGH" if phase == "poisoned" else "INFO",
    }
