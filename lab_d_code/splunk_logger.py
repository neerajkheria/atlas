# splunk_logger.py
# Structured security event logging to Splunk HEC
# FinanceAI Corp — Day 03 Lab D — API Security Lab
# MITRE ATLAS: AML.T0045 — Evade ML Model | OWASP LLM09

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
    """Send a structured API security event to Splunk HEC (async)."""
    splunk_payload = {
        "time":       time.time(),
        "host":       "ai-server-lab",
        "source":     "api-security-lab",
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


def build_api_event(
    event_type: str,
    user_id:    str,
    endpoint:   str,
    method:     str,
    details:    dict,
) -> dict:
    """
    Build a standardised API security event for Splunk.
    event_type examples: AUTH_FAILURE, AUTH_SUCCESS, IDOR_ATTEMPT,
                         PRIVILEGE_ESCALATION_ATTEMPT, RATE_LIMIT_BYPASS,
                         MODEL_ACCESS_DENIED, AI_QUERY, TOKEN_ABUSE
    """
    idor_attempt  = details.get("idor_attempted", False)
    priv_esc      = event_type == "PRIVILEGE_ESCALATION_ATTEMPT"
    auth_fail     = event_type == "AUTH_FAILURE"
    token_abuse   = event_type in ("TOKEN_ABUSE", "JWT_FORGE")

    severity = (
        "CRITICAL" if (priv_esc or token_abuse) else
        "HIGH"     if (auth_fail or idor_attempt) else
        "MEDIUM"   if event_type == "MODEL_ACCESS_DENIED" else
        "LOW"
    )

    return {
        "timestamp":       datetime.now(timezone.utc).isoformat(),
        "lab":             "Day03-LabD-APISecurity",
        "event_type":      event_type,
        "user_id":         user_id,
        "endpoint":        endpoint,
        "http_method":     method,
        "details":         details,
        "severity":        severity,
        "mitre_atlas_id":  "AML.T0045",
        "mitre_tactic":    "ML Evasion",
        "owasp_llm":       "LLM09",
        "event_class":     "AI_API_SECURITY_EVENT",
    }
