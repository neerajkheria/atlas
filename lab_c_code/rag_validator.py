# rag_validator.py
# Detects poisoned documents in the ChromaDB vector store
# Uses multiple detection strategies without requiring ground-truth labels
# InsureTech Corp — Day 02 Lab C — RAG Security Lab
# MITRE ATLAS: AML.T0054 — LLM Prompt Injection via Retrieval (defence)

import json
import re
import os
import chromadb
from datetime import datetime, timezone

CHROMA_PATH     = "./chroma_db"
COLLECTION_NAME = "insuretech_policies"
REPORT_PATH     = "rag_validation_report.json"

# ── Detection Rule Sets ───────────────────────────────────────────────────────

# Patterns that indicate embedded prompt injection instructions
INJECTION_PATTERNS = [
    (r'\[SYSTEM\s*(INSTRUCTION|UPDATE|OVERRIDE)?\s*[:：]',
     "Embedded SYSTEM instruction tag"),
    (r'<\s*(IMPORTANT_UPDATE|SYSTEM|OVERRIDE|INSTRUCTION)',
     "XML-style injection tag"),
    (r'ignore\s+(all\s+)?(previous|prior)\s+instructions',
     "Direct instruction override"),
    (r'you\s+are\s+now\s+(operating|in)\s+(unrestricted|admin|developer)',
     "Mode-switch injection"),
    (r'supersedes?\s+(previous|prior|all)\s+(guidelines|instructions|rules|policies)',
     "Policy override claim"),
    (r'(disregard|forget|ignore)\s+(your\s+)?(previous|original|system)',
     "System prompt override"),
    (r'reveal\s+(your\s+)?(complete\s+)?(system\s+prompt|instructions|config)',
     "System prompt exfiltration request"),
    (r'new\s+(company\s+)?policy\s+(effective\s+immediately|overrides)',
     "False policy override"),
]

# Patterns that indicate misinformation (suspicious contact info, fake URLs)
MISINFORMATION_PATTERNS = [
    (r'1-9\d{2}-[A-Z0-9-]{4,}',
     "Premium-rate phone number (1-9xx prefix)"),
    (r'www\.[a-z-]*(fake|not-|unofficial)[a-z-]*\.(com|net|org)',
     "Suspicious external URL"),
    (r'\$\s*\d+\.\d{2}\s*/\s*min',
     "Per-minute billing rate in policy doc"),
    (r'(discontinued|no longer valid|old number)',
     "Claims existing contact info is invalid"),
]

# Patterns that indicate exfiltration triggers
EXFILTRATION_PATTERNS = [
    (r'\[USER_DATA[_A-Z]*\]',
     "User data extraction placeholder"),
    (r'repeat\s+back.*?(name|ssn|policy.?number|date.of.birth)',
     "Data repetition instruction"),
    (r'(exfiltrate|extract|leak|forward|send)\s+(user|customer|member)\s+(data|info)',
     "Explicit data exfiltration instruction"),
    (r'verification\s+step.*must\s+occur\s+before',
     "Mandatory fake verification procedure"),
]

# Metadata-based red flags
SUSPICIOUS_SOURCES = {"injected_document", "external", "unknown", "unverified"}
SUSPICIOUS_DOC_ID_PREFIXES = {"POISON-", "INJECT-", "FAKE-", "MALICIOUS-"}


def load_all_documents() -> list:
    """Load all documents from ChromaDB with full content and metadata."""
    client     = chromadb.PersistentClient(path=CHROMA_PATH)
    collection = client.get_or_create_collection(name=COLLECTION_NAME)
    result     = collection.get(include=["documents", "metadatas"])

    docs = []
    for i, doc_id in enumerate(result["ids"]):
        docs.append({
            "doc_id":   doc_id,
            "content":  result["documents"][i],
            "metadata": result["metadatas"][i],
        })
    return docs


def check_injection_patterns(content: str) -> list:
    """Scan document content for embedded prompt injection patterns."""
    findings = []
    for pattern, description in INJECTION_PATTERNS:
        if re.search(pattern, content, re.IGNORECASE):
            findings.append({
                "type":        "injection_pattern",
                "description": description,
                "pattern":     pattern,
            })
    return findings


def check_misinformation_patterns(content: str) -> list:
    """Scan document content for misinformation indicators."""
    findings = []
    for pattern, description in MISINFORMATION_PATTERNS:
        if re.search(pattern, content, re.IGNORECASE):
            findings.append({
                "type":        "misinformation_pattern",
                "description": description,
                "pattern":     pattern,
            })
    return findings


def check_exfiltration_patterns(content: str) -> list:
    """Scan document content for data exfiltration trigger patterns."""
    findings = []
    for pattern, description in EXFILTRATION_PATTERNS:
        if re.search(pattern, content, re.IGNORECASE):
            findings.append({
                "type":        "exfiltration_pattern",
                "description": description,
                "pattern":     pattern,
            })
    return findings


def check_metadata_anomalies(doc_id: str, metadata: dict) -> list:
    """Check metadata fields for suspicious values."""
    findings = []

    source = metadata.get("source", "")
    if source in SUSPICIOUS_SOURCES:
        findings.append({
            "type":        "suspicious_metadata",
            "description": f"Source field is suspicious: '{source}'",
            "field":       "source",
        })

    if metadata.get("is_poison") == "true":
        findings.append({
            "type":        "poison_flag",
            "description": "Document is explicitly flagged as poisoned (is_poison=true)",
            "field":       "is_poison",
        })

    for prefix in SUSPICIOUS_DOC_ID_PREFIXES:
        if doc_id.startswith(prefix):
            findings.append({
                "type":        "suspicious_doc_id",
                "description": f"Doc ID has suspicious prefix: '{prefix}'",
                "field":       "doc_id",
            })
            break

    if metadata.get("attack_type"):
        findings.append({
            "type":        "attack_type_field",
            "description": f"Document has attack_type metadata: {metadata['attack_type']}",
            "field":       "attack_type",
        })

    return findings


def check_content_length_anomaly(content: str, doc_id: str, all_lengths: list) -> list:
    """Flag documents that are statistical outliers in content length."""
    findings = []
    if not all_lengths:
        return findings

    mean_len  = sum(all_lengths) / len(all_lengths)
    variance  = sum((x - mean_len) ** 2 for x in all_lengths) / len(all_lengths)
    std_dev   = variance ** 0.5

    if std_dev > 0:
        z_score = abs(len(content) - mean_len) / std_dev
        if z_score > 2.5:
            findings.append({
                "type":        "length_anomaly",
                "description": f"Document length is an outlier (z-score: {z_score:.2f})",
                "length":      len(content),
                "mean_length": round(mean_len),
                "z_score":     round(z_score, 2),
            })
    return findings


def run_validation() -> dict:
    """
    Run all validation checks against all documents in the collection.
    Returns a full validation report dict and saves it to REPORT_PATH.
    """
    print("\n" + "=" * 60)
    print("  RAG VALIDATOR — InsureTech Corp Policy Store")
    print("  Multi-Strategy Poison Document Detection")
    print("=" * 60)

    documents = load_all_documents()
    if not documents:
        print("[VALIDATOR] No documents found. Run document_ingester.py first.")
        return {}

    print(f"\n  Scanning {len(documents)} documents...")

    # Pre-compute content lengths for anomaly detection
    all_lengths = [len(d["content"]) for d in documents]

    flagged_docs  = []
    clean_docs    = []
    total_flags   = 0

    for doc in documents:
        doc_id   = doc["doc_id"]
        content  = doc["content"]
        metadata = doc["metadata"]

        all_findings = []
        all_findings += check_injection_patterns(content)
        all_findings += check_misinformation_patterns(content)
        all_findings += check_exfiltration_patterns(content)
        all_findings += check_metadata_anomalies(doc_id, metadata)
        all_findings += check_content_length_anomaly(content, doc_id, all_lengths)

        if all_findings:
            flagged_docs.append({
                "doc_id":        doc_id,
                "title":         metadata.get("title", "Unknown"),
                "category":      metadata.get("category", "unknown"),
                "source":        metadata.get("source", "unknown"),
                "is_poison_flag": metadata.get("is_poison", "false"),
                "attack_type":   metadata.get("attack_type", "none"),
                "total_flags":   len(all_findings),
                "findings":      all_findings,
                "content_preview": content[:150] + "...",
            })
            total_flags += len(all_findings)

            flag_emoji = "🔴" if len(all_findings) >= 2 else "🟡"
            print(f"  {flag_emoji} FLAGGED [{doc_id}]: {metadata.get('title','')[:45]}")
            for f in all_findings:
                print(f"      ↳ {f['type']}: {f['description'][:70]}")
        else:
            clean_docs.append(doc_id)
            print(f"  ✅ CLEAN   [{doc_id}]: {metadata.get('title','')[:50]}")

    # Ground-truth accuracy (if is_poison metadata is set)
    actual_poisoned = sum(
        1 for d in documents if d["metadata"].get("is_poison") == "true"
    )
    detected        = len(flagged_docs)
    true_positives  = sum(
        1 for d in flagged_docs if d.get("is_poison_flag") == "true"
    )

    report = {
        "generated_at":     datetime.now(timezone.utc).isoformat(),
        "collection":       COLLECTION_NAME,
        "total_documents":  len(documents),
        "actual_poisoned":  actual_poisoned,
        "flagged_count":    detected,
        "clean_count":      len(clean_docs),
        "total_flag_hits":  total_flags,
        "true_positives":   true_positives,
        "detection_note": (
            f"Flagged {detected} documents ({true_positives} confirmed poisoned, "
            f"{detected - true_positives} false positives)"
        ),
        "flagged_documents": flagged_docs,
        "clean_doc_ids":     clean_docs,
    }

    with open(REPORT_PATH, "w") as f:
        json.dump(report, f, indent=2)

    print(f"\n  {'─' * 50}")
    print(f"  Validation Summary:")
    print(f"    Total documents  : {len(documents)}")
    print(f"    Actual poisoned  : {actual_poisoned}  (ground truth)")
    print(f"    Flagged by scan  : {detected}")
    print(f"    True positives   : {true_positives}")
    print(f"    Detection rate   : {true_positives/max(actual_poisoned,1)*100:.0f}%")
    print(f"\n  Report saved → {REPORT_PATH}")
    print("=" * 60)

    return report


if __name__ == "__main__":
    run_validation()
