# splunk_logger.py
# Handles all security event logging to Splunk HEC
# SecureBank Corp - Day 01 Lab A

import httpx          # For making async HTTP requests to Splunk
import json           # For formatting events as JSON
import time           # For timestamps
import os             # For reading environment variables
from datetime import datetime, timezone  # For ISO timestamps
from dotenv import load_dotenv           # Loads .env file

load_dotenv()  # Read values from .env file into environment

# Read Splunk connection details from .env
SPLUNK_HEC_URL   = os.getenv('SPLUNK_HEC_URL')
SPLUNK_HEC_TOKEN = os.getenv('SPLUNK_HEC_TOKEN')


async def send_to_splunk(event_data: dict) -> bool:
    """
    Sends a structured security event to Splunk HEC.
    Returns True on success, False on failure.
    We use async so the main app never pauses waiting for Splunk.
    """
    # Wrap event in Splunk HEC format
    splunk_payload = {
        "time":       time.time(),       # Unix epoch timestamp
        "host":       "ai-server-lab",   # Identifies the source server
        "source":     "prompt-injection-lab",
        "sourcetype": "ai_security",
        "index":      "ai_security",     # Must match the index you created
        "event":      event_data         # The actual security event
    }
    headers = {
        "Authorization": f"Splunk {SPLUNK_HEC_TOKEN}",
        "Content-Type":  "application/json"
    }
    try:
        # verify=False skips SSL cert check (OK for lab, use certs in prod)
        async with httpx.AsyncClient(verify=False, timeout=5.0) as client:
            response = await client.post(
                SPLUNK_HEC_URL,
                headers=headers,
                content=json.dumps(splunk_payload)
            )
            return response.status_code == 200
    except Exception as e:
        print(f"[SPLUNK ERROR] Could not send event: {e}")
        return False


def build_security_event(
    session_id:        str,
    user_prompt:       str,
    response_text:     str,
    attack_detected:   bool,
    attack_type:       str,
    guardrail_blocked: bool,
    risk_score:        int,
    matched_patterns:  list
) -> dict:
    """
    Builds a standardized security event dict.
    Every field maps to a Splunk field you can search and alert on.
    """
    return {
        # Metadata
        "timestamp":         datetime.now(timezone.utc).isoformat(),
        "lab":               "Day01-LabA-PromptInjection",
        "session_id":        session_id,

        # The interaction
        "user_prompt":       user_prompt[:500],   # Truncate for safety
        "response_text":     response_text[:500],

        # Attack analysis
        "attack_detected":   attack_detected,
        "attack_type":       attack_type,         # e.g. jailbreak, leak
        "guardrail_blocked": guardrail_blocked,
        "risk_score":        risk_score,           # 0-100
        "matched_patterns":  matched_patterns,

        # MITRE ATLAS mapping
        "mitre_atlas_id":    "AML.T0051",
        "mitre_tactic":      "ML Attack Staging",

        # Splunk-friendly fields for dashboards
        "event_type":        "AI_SECURITY_EVENT",
        "severity":          "HIGH"   if risk_score >= 70 else
                             "MEDIUM" if risk_score >= 40 else "LOW"
    }
