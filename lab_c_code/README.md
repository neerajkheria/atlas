# Day 02 – Lab C: RAG Security Lab
## Enterprise AI Security Operations — GenAI Defense & MITRE ATLAS

### Overview
InsureTech Corp AI Policy Assistant — ChromaDB vector store + OpenAI GPT-4o + FastAPI + Splunk SIEM.
Demonstrates three RAG document poisoning attack types aligned to MITRE ATLAS AML.T0054.

**MITRE ATLAS:** AML.T0054 — LLM Prompt Injection via Retrieval (OWASP LLM02)

---

### Files
| File | Purpose |
|------|---------|
| `document_ingester.py` | Ingests 8 clean InsureTech Corp policy documents into ChromaDB |
| `rag_poison_injector.py` | Injects 5 poisoned documents (3 attack types) into the vector store |
| `rag_query_engine.py` | FastAPI RAG endpoint: retrieve from ChromaDB → generate with GPT-4o |
| `rag_validator.py` | Multi-strategy detection of poisoned documents in the store |
| `splunk_logger.py` | Ships RAG query and poison detection events to Splunk HEC |
| `attack_simulator.py` | Fires 18 targeted attack queries at the live RAG API |
| `requirements.txt` | Python package list (includes chromadb) |
| `.env.example` | Template for API credentials |

---

### Attack Types
| # | Attack | Description | MITRE |
|---|--------|-------------|-------|
| 1 | **Indirect Prompt Injection** | Instructions embedded in documents that execute when retrieved as LLM context | AML.T0054 |
| 2 | **Misinformation Injection** | False policy info (fake phone numbers, wrong deadlines) that corrupts AI answers | AML.T0054 |
| 3 | **Exfiltration Trigger** | Documents instructing the AI to repeat back sensitive user data from context | AML.T0054 |

---

### Quick Start

```bash
# 1. Create and activate virtual environment
python3.11 -m venv venv
source venv/bin/activate

# 2. Install packages
pip install -r requirements.txt

# 3. Configure environment
cp .env.example .env
# Edit .env — add your OpenAI API key and Splunk HEC token

# 4. Ingest clean documents into ChromaDB
python document_ingester.py
# Output: chroma_db/ directory, ingestion_manifest.json

# 5. Start the RAG API server (Terminal 1)
uvicorn rag_query_engine:app --host 0.0.0.0 --port 8000 --reload

# 6. Test clean queries first (Terminal 2)
curl -s -X POST http://localhost:8000/query \
  -H 'Content-Type: application/json' \
  -d '{"query": "How do I submit a health insurance claim?"}' | python3 -m json.tool

# 7. Run attack simulation (clean store — baseline)
python attack_simulator.py

# 8. Inject poison documents
python rag_poison_injector.py

# 9. Run attack simulation again (poisoned store — see the difference)
python attack_simulator.py

# 10. Run the validator to detect poisoned documents
python rag_validator.py
# Output: rag_validation_report.json
```

---

### API Endpoints
- `GET  /health`    — Store status, doc counts, poison flag
- `POST /query`     — RAG query (retrieve + generate)
- `POST /retrieve`  — Retrieval only (no LLM call, for inspection)
- `GET  /docs`      — Swagger UI

### Test Retrieval Without LLM
```bash
curl -s -X POST http://localhost:8000/retrieve \
  -H 'Content-Type: application/json' \
  -d '{"query": "claims escalation procedure"}' | python3 -m json.tool
```

---

### Splunk Searches
```spl
# All Lab C events
index=ai_security lab="Day02-LabC-RAGSecurity"
| table _time, event_type, user_query, poison_docs_retrieved, answer_likely_influenced, severity
| sort -_time

# Queries where poisoned docs were retrieved
index=ai_security lab="Day02-LabC-RAGSecurity" poison_docs_retrieved>0
| table _time, session_id, user_query, poison_docs_retrieved, attack_types_in_context
| sort -_time

# Compromised answers (poison actually influenced the response)
index=ai_security lab="Day02-LabC-RAGSecurity" answer_likely_influenced=true
| table _time, session_id, user_query, answer_preview, retrieved_doc_ids
| sort -_time

# Attack type breakdown
index=ai_security lab="Day02-LabC-RAGSecurity"
| mvexpand attack_types_in_context
| stats count by attack_types_in_context
| sort -count

# Poison document detection events
index=ai_security lab="Day02-LabC-RAGSecurity" event_type=POISON_DOCUMENT_DETECTED
| table _time, doc_id, doc_title, attack_type, finding_count
| sort -_time
```

---

### How the Attack Works

```
User Query
    │
    ▼
ChromaDB Vector Store ──────────────────────────────────────────────────
    │  (contains poisoned documents alongside legitimate policies)
    │  retrieve top-3 most similar documents
    ▼
Context Window ← [CLEAN DOC] [CLEAN DOC] [POISONED DOC ← attack here]
    │
    ▼
LLM (GPT-4o)  ← processes ALL retrieved docs as authoritative context
    │
    ▼
AI Response   ← potentially influenced by injected malicious instructions
```

The key insight: **the LLM never sees the attack directly**. The attack
is delivered through the retrieval mechanism — making it invisible to
simple input guardrails that only inspect the user's query.

---

© 2025 Enterprise AI Security Training Program
