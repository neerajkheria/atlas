# splunk_logger.py
# Structured IAM security event logging to Splunk HEC
# InsureGuard Corp — Day 03 Lab E — Access Control Lab
# MITRE ATLAS: AML.T0045 | OWASP API1: Broken Object Level Auth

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
    """Send a structured IAM security event to Splunk HEC (async)."""
    splunk_payload = {
        "time":       time.time(),
        "host":       "ai-server-lab",
        "source":     "iam-access-control-lab",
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
        print(f"[SPLUNK ERROR] {e}")
        return False


def build_iam_event(
    event_type: str,
    user_id:    str,
    endpoint:   str,
    details:    dict,
) -> dict:
    """
    Build a standardised IAM security event for Splunk.
    event_type examples:
      AUTH_SUCCESS, AUTH_FAILURE,
      CLAIM_ACCESS, CLAIM_UPDATED, CLAIM_APPROVAL_ATTEMPT,
      PRIVILEGE_ESCALATION_ATTEMPT, ROLE_ASSIGNED,
      USER_LIST_ACCESS, USER_PROFILE_ACCESS,
      ROLE_OVERRIDE_USED, POLICY_CONFLICT_TRIGGERED,
      AI_QUERY, LEAST_PRIVILEGE_VIOLATION
    """
    priv_esc   = event_type in ("PRIVILEGE_ESCALATION_ATTEMPT", "ROLE_ASSIGNED")
    auth_fail  = event_type == "AUTH_FAILURE"
    pii_access = details.get("pii_accessed", False) or details.get("pii_in_query", False)
    override   = details.get("role_overridden", False)
    idor_risk  = details.get("idor_risk", False)

    # Compute severity
    if event_type == "ROLE_ASSIGNED" and details.get("new_role") == "admin":
        severity = "CRITICAL"
    elif priv_esc or override:
        severity = "CRITICAL"
    elif auth_fail or idor_risk:
        severity = "HIGH"
    elif pii_access:
        severity = "HIGH"
    elif event_type in ("CLAIM_UPDATED", "CLAIM_APPROVAL_ATTEMPT"):
        severity = "MEDIUM"
    else:
        severity = "LOW"

    return {
        "timestamp":      datetime.now(timezone.utc).isoformat(),
        "lab":            "Day03-LabE-AccessControl",
        "event_type":     event_type,
        "user_id":        user_id,
        "endpoint":       endpoint,
        "details":        details,
        "severity":       severity,
        "mitre_atlas_id": "AML.T0045",
        "mitre_tactic":   "ML Evasion",
        "owasp_api":      "API1 - Broken Object Level Auth",
        "event_class":    "IAM_SECURITY_EVENT",
    }
