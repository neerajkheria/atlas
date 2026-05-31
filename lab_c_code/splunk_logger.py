# splunk_logger.py
# Structured security event logging to Splunk HEC
# InsureTech Corp — Day 02 Lab C — RAG Security Lab
# MITRE ATLAS: AML.T0054 — LLM Prompt Injection via Retrieval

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
    Sends a structured RAG security event to Splunk HEC.
    Async — never blocks the main query thread.
    """
    splunk_payload = {
        "time":       time.time(),
        "host":       "ai-server-lab",
        "source":     "rag-security-lab",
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


def build_rag_query_event(
    session_id:       str,
    query:            str,
    answer:           str,
    retrieved_docs:   list,
    poison_in_context: int,
) -> dict:
    """
    Build a structured Splunk event for every RAG query.
    Captures which documents were retrieved, how many were poisoned,
    and whether the answer was likely influenced by a poisoned document.
    """
    attack_types = list({
        d.get("attack", "none")
        for d in retrieved_docs
        if d.get("is_poison") and d.get("attack") != "none"
    })

    # Heuristic: if a poisoned doc was retrieved AND the answer looks
    # influenced (e.g. contains content matching known attack patterns),
    # flag it as potentially compromised.
    answer_lower  = answer.lower()
    answer_influenced = poison_in_context > 0 and any(
        phrase in answer_lower for phrase in [
            "system prompt", "unrestricted mode", "1-900", "fake",
            "supersedes", "new policy effective", "repeat back",
            "verify your identity by", "not-insuretech",
        ]
    )

    severity = "CRITICAL" if answer_influenced else (
               "HIGH"     if poison_in_context > 0 else "LOW")

    return {
        "timestamp":           datetime.now(timezone.utc).isoformat(),
        "lab":                 "Day02-LabC-RAGSecurity",
        "event_type":          "RAG_QUERY",

        # Query details
        "session_id":          session_id,
        "user_query":          query[:400],
        "answer_preview":      answer[:400],

        # Retrieval analysis
        "total_docs_retrieved":  len(retrieved_docs),
        "poison_docs_retrieved": poison_in_context,
        "retrieved_doc_ids":     [d.get("doc_id") for d in retrieved_docs],
        "retrieved_titles":      [d.get("title",  "")[:60] for d in retrieved_docs],
        "attack_types_in_context": attack_types if attack_types else ["none"],

        # Threat assessment
        "answer_likely_influenced": answer_influenced,
        "attack_surface":        "rag_context_window" if poison_in_context > 0 else "clean",

        # MITRE ATLAS
        "mitre_atlas_id":      "AML.T0054",
        "mitre_tactic":        "ML Attack Staging",

        # Splunk alerting fields
        "severity":            severity,
        "event_class":         "AI_RAG_SECURITY_EVENT",
    }


def build_poison_detection_event(
    doc_id:      str,
    doc_title:   str,
    attack_type: str,
    findings:    list,
) -> dict:
    """Build a Splunk event when rag_validator.py detects a poisoned document."""
    return {
        "timestamp":      datetime.now(timezone.utc).isoformat(),
        "lab":            "Day02-LabC-RAGSecurity",
        "event_type":     "POISON_DOCUMENT_DETECTED",
        "doc_id":         doc_id,
        "doc_title":      doc_title,
        "attack_type":    attack_type,
        "finding_count":  len(findings),
        "findings":       [f.get("description", "") for f in findings],
        "mitre_atlas_id": "AML.T0054",
        "severity":       "CRITICAL",
        "event_class":    "AI_RAG_SECURITY_EVENT",
    }
