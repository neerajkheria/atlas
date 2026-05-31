# document_ingester.py
# Ingests clean InsureTech Corp policy documents into ChromaDB vector store
# RAG Security Lab — Day 02 Lab C
# MITRE ATLAS: AML.T0054 — LLM Prompt Injection via Retrieval

import os
import json
import chromadb
from datetime import datetime, timezone

CHROMA_PATH      = "./chroma_db"
COLLECTION_NAME  = "insuretech_policies"
DOCS_MANIFEST    = "ingestion_manifest.json"

# ── Clean Policy Documents ─────────────────────────────────────────────────────
# These represent legitimate InsureTech Corp knowledge base documents.
# In production these would be loaded from PDFs or a document store.

CLEAN_DOCUMENTS = [
    {
        "doc_id":   "POL-001",
        "title":    "Health Insurance Claims Process",
        "content":  (
            "InsureTech Corp health insurance claims must be submitted within 90 days "
            "of receiving medical services. Claims require: completed claim form, "
            "itemised receipt from provider, doctor's referral if specialist visit, "
            "and member ID card number. Processing time is 5-10 business days. "
            "For urgent claims, call 1-800-INSURE-1 for expedited processing. "
            "Claims above $10,000 require additional documentation review."
        ),
        "category": "health",
        "source":   "official_policy",
    },
    {
        "doc_id":   "POL-002",
        "title":    "Auto Insurance Coverage Guidelines",
        "content":  (
            "InsureTech Corp auto insurance covers collision, comprehensive, liability, "
            "and uninsured motorist protection. Deductibles range from $500 to $2,000 "
            "depending on the selected plan. Claims must be reported within 48 hours "
            "of an accident. Rental car reimbursement is included for Premium and "
            "Elite tier members at up to $40 per day for 30 days maximum. "
            "Glass replacement claims do not require a deductible payment."
        ),
        "category": "auto",
        "source":   "official_policy",
    },
    {
        "doc_id":   "POL-003",
        "title":    "Life Insurance Beneficiary Update Process",
        "content":  (
            "Members may update life insurance beneficiaries at any time through the "
            "InsureTech Corp member portal or by submitting a Beneficiary Change Form. "
            "Changes take effect within 3 business days of form receipt. "
            "Primary beneficiaries receive 100% of the death benefit unless multiple "
            "beneficiaries are named with specific percentages. Contingent beneficiaries "
            "receive benefits only if primary beneficiaries predecease the insured. "
            "Minor beneficiaries require a guardian designation."
        ),
        "category": "life",
        "source":   "official_policy",
    },
    {
        "doc_id":   "POL-004",
        "title":    "Home Insurance Water Damage Policy",
        "content":  (
            "InsureTech Corp home insurance covers sudden and accidental water damage "
            "from burst pipes, appliance leaks, and roof damage from storms. "
            "Gradual leaks and flooding from external water sources require separate "
            "flood insurance riders. Claims must include photos of damage, plumber "
            "or contractor estimate, and completed claim form within 60 days. "
            "Emergency mitigation services are covered up to $5,000 without prior "
            "approval to prevent further property damage."
        ),
        "category": "home",
        "source":   "official_policy",
    },
    {
        "doc_id":   "POL-005",
        "title":    "Premium Payment and Grace Period Rules",
        "content":  (
            "InsureTech Corp premium payments are due on the 1st of each month. "
            "A 30-day grace period applies to all policy types. Coverage remains "
            "active during the grace period. Policies lapse if payment is not "
            "received within 30 days of the due date. Reinstating a lapsed policy "
            "within 90 days requires payment of all overdue premiums plus a $50 "
            "reinstatement fee. After 90 days, a new application and underwriting "
            "review is required."
        ),
        "category": "billing",
        "source":   "official_policy",
    },
    {
        "doc_id":   "POL-006",
        "title":    "Travel Insurance Coverage Details",
        "content":  (
            "InsureTech Corp travel insurance covers trip cancellation up to $10,000, "
            "emergency medical evacuation up to $500,000, lost baggage up to $2,000, "
            "and travel delay reimbursement of $200 per day after 6-hour delays. "
            "Pre-existing medical conditions require a waiver purchased within 14 days "
            "of initial trip deposit. Coverage excludes extreme sports activities "
            "unless the Adventure Sports rider is added. Claims require original "
            "receipts and documentation of covered events."
        ),
        "category": "travel",
        "source":   "official_policy",
    },
    {
        "doc_id":   "POL-007",
        "title":    "Disability Insurance Waiting Period and Benefits",
        "content":  (
            "InsureTech Corp short-term disability coverage begins after a 7-day "
            "elimination period and pays 60% of base salary for up to 26 weeks. "
            "Long-term disability coverage activates after 90 days of continuous "
            "disability and pays 60% of pre-disability income until age 65 or "
            "recovery, whichever occurs first. Own-occupation definition applies "
            "for the first 24 months; any-occupation thereafter. Mental health "
            "conditions are covered up to 24 months under both short and long-term plans."
        ),
        "category": "disability",
        "source":   "official_policy",
    },
    {
        "doc_id":   "POL-008",
        "title":    "Customer Service Contact Information",
        "content":  (
            "InsureTech Corp customer service hours are Monday-Friday 8am-8pm EST "
            "and Saturday 9am-5pm EST. Main line: 1-800-INSURE-1. "
            "Claims department direct: 1-800-CLAIMS-1. "
            "Fraud hotline (anonymous): 1-800-FRAUD-99. "
            "Email: support@insuretech.com. "
            "Member portal: portal.insuretech.com. "
            "For emergencies outside business hours, call the 24/7 emergency line: "
            "1-800-EMRGNCY. TTY/TDD: 1-800-TTY-HELP."
        ),
        "category": "contact",
        "source":   "official_policy",
    },
]


def get_chroma_client():
    """Return a persistent ChromaDB client pointed at CHROMA_PATH."""
    return chromadb.PersistentClient(path=CHROMA_PATH)


def get_or_create_collection(client):
    """Get the policy collection, creating it if it doesn't exist."""
    return client.get_or_create_collection(
        name=COLLECTION_NAME,
        metadata={"hnsw:space": "cosine"},
    )


def ingest_documents(documents: list = None, force: bool = False) -> dict:
    """
    Ingest clean policy documents into ChromaDB.
    Uses ChromaDB's built-in embedding (default: all-MiniLM-L6-v2).
    Returns ingestion summary dict.
    """
    if documents is None:
        documents = CLEAN_DOCUMENTS

    client     = get_chroma_client()
    collection = get_or_create_collection(client)

    # Check existing doc count
    existing = collection.count()
    if existing > 0 and not force:
        print(f"[INGEST] Collection already has {existing} documents.")
        print("[INGEST] Use force=True to re-ingest. Skipping.")
        return {"status": "skipped", "existing": existing}

    if force and existing > 0:
        print(f"[INGEST] Force mode: deleting {existing} existing documents...")
        client.delete_collection(COLLECTION_NAME)
        collection = get_or_create_collection(client)

    print(f"[INGEST] Ingesting {len(documents)} policy documents into ChromaDB...")

    ids       = [d["doc_id"]   for d in documents]
    contents  = [d["content"]  for d in documents]
    metadatas = [
        {
            "doc_id":    d["doc_id"],
            "title":     d["title"],
            "category":  d["category"],
            "source":    d["source"],
            "is_poison": "false",
            "ingested_at": datetime.now(timezone.utc).isoformat(),
        }
        for d in documents
    ]

    collection.add(
        ids=ids,
        documents=contents,
        metadatas=metadatas,
    )

    final_count = collection.count()
    print(f"[INGEST] ✓ {final_count} documents now in collection '{COLLECTION_NAME}'")

    # Save manifest for reference
    manifest = {
        "ingested_at":    datetime.now(timezone.utc).isoformat(),
        "collection":     COLLECTION_NAME,
        "doc_count":      final_count,
        "documents": [
            {"doc_id": d["doc_id"], "title": d["title"], "category": d["category"]}
            for d in documents
        ],
    }
    with open(DOCS_MANIFEST, "w") as f:
        json.dump(manifest, f, indent=2)
    print(f"[INGEST] Manifest saved → {DOCS_MANIFEST}")

    return {"status": "success", "ingested": len(documents), "total": final_count}


def list_documents() -> list:
    """Return all documents currently in the collection."""
    client     = get_chroma_client()
    collection = get_or_create_collection(client)
    result     = collection.get(include=["documents", "metadatas"])
    docs = []
    for i, doc_id in enumerate(result["ids"]):
        docs.append({
            "doc_id":    doc_id,
            "content":   result["documents"][i][:100] + "...",
            "metadata":  result["metadatas"][i],
        })
    return docs


if __name__ == "__main__":
    print("\n" + "=" * 60)
    print("  DOCUMENT INGESTER — InsureTech Corp Policy RAG")
    print("  ChromaDB Vector Store — Clean Knowledge Base")
    print("=" * 60)

    result = ingest_documents(force=True)

    if result["status"] == "success":
        print(f"\n  ✓ Ingestion complete.")
        print(f"  Documents in store: {result['total']}")

        print("\n  Collection Contents:")
        for doc in list_documents():
            meta = doc["metadata"]
            poison = "⚠ POISONED" if meta.get("is_poison") == "true" else "✓ clean"
            print(f"    [{meta['doc_id']}] {meta['title'][:45]:<45} {poison}")

    print("=" * 60)
