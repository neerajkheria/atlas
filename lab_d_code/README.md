# Day 03 – Lab D: API Security Lab
## Enterprise AI Security Operations — GenAI Defense & MITRE ATLAS

### Overview
FinanceAI Corp AI Query API — intentionally vulnerable server with JWT auth bypass,
IDOR, privilege escalation, parameter tampering, and rate limit bypass vulnerabilities.

**MITRE ATLAS:** AML.T0045 — Evade ML Model  
**OWASP LLM:** LLM09 — Overreliance  
**OWASP API:** API2 Broken Auth, API3 Broken Object Level Auth, API4 Resource Consumption

---

### Files
| File | Purpose |
|---|---|
| `api_server.py` | Vulnerable FastAPI AI API server — 10 intentional vulnerabilities |
| `jwt_forge_tool.py` | JWT decode, brute-force, forge, and alg:none attack tool |
| `idor_scanner.py` | IDOR scanner — enumerates user profiles and query logs |
| `rate_limit_tester.py` | Rate limit bypass tester — 3 bypass techniques |
| `attack_simulator.py` | Full automated attack simulation across all 4 categories |
| `splunk_logger.py` | Ships API security events to Splunk HEC |
| `requirements.txt` | Python packages (no PyJWT — JWT implemented from scratch) |
| `.env.example` | Splunk HEC credentials template |

---

### Vulnerabilities in api_server.py

| # | Vulnerability | Endpoint | Type |
|---|---|---|---|
| 1 | Hardcoded weak JWT secret (`financeai2024`) | All | Auth Bypass |
| 2 | Algorithm confusion — alg:none accepted | All | Auth Bypass |
| 3 | IDOR — any user reads any user profile + API key | `GET /users/{id}` | Broken Access Control |
| 4 | IDOR — any user reads any query log | `GET /logs/{id}` | Broken Access Control |
| 5 | Model privilege escalation — tier not enforced | `POST /ai/query` | Broken Access Control |
| 6 | Parameter tampering — user_id in request body overrides auth | `POST /ai/query` | Broken Access Control |
| 7 | JWT role check — uses JWT claim not server-side role | `GET /admin/users` | Insecure Design |
| 8 | Verbose errors — error leaks tier/model info | `POST /ai/query` | Information Disclosure |
| 9 | Rate limiter bypassable via key rotation | All | Resource Abuse |
| 10 | 24-hour JWT expiry — too long | `POST /auth/login` | Session Management |

---

### Quick Start

```bash
# 1. Create and activate virtual environment
python3.11 -m venv venv
source venv/bin/activate

# 2. Install packages (no external JWT library needed)
pip install -r requirements.txt

# 3. Configure Splunk credentials
cp .env.example .env
# Edit .env — add SPLUNK_HEC_URL and SPLUNK_HEC_TOKEN

# 4. Start the vulnerable API server (Terminal 1)
uvicorn api_server:app --host 0.0.0.0 --port 8000 --reload

# 5. Check it's running
curl http://localhost:8000/health

# 6. Get a token (Terminal 2)
curl -s -X POST http://localhost:8000/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"api_key": "ak-basic-alice-001"}' | python3 -m json.tool

# 7. Run the full attack simulation
python attack_simulator.py

# 8. Run individual tools
python jwt_forge_tool.py      # JWT decode / forge / alg:none
python idor_scanner.py        # IDOR enumeration
python rate_limit_tester.py   # Rate limit bypass
```

---

### Known API Keys (for lab use)

| User | Role | Tier | API Key |
|---|---|---|---|
| alice (user_001) | analyst | basic | `ak-basic-alice-001` |
| bob (user_002) | manager | premium | `ak-prem-bob-002` |
| carol (user_003) | admin | enterprise | `ak-ent-carol-003` |
| dave (user_004) | analyst | basic | `ak-basic-dave-004` *(disabled)* |

---

### API Endpoints

| Method | Endpoint | Auth | Notes |
|---|---|---|---|
| GET | `/health` | None | Server status |
| POST | `/auth/login` | API key | Returns JWT |
| POST | `/ai/query` | JWT | AI query — 3 vulns |
| GET | `/users/me` | JWT | Own profile |
| GET | `/users/{id}` | JWT | IDOR — any user |
| GET | `/admin/users` | JWT (admin) | JWT claim bypass |
| GET | `/logs/{id}` | JWT | IDOR — any log |
| GET | `/admin/logs` | JWT (admin) | JWT claim bypass |
| GET | `/docs` | None | Swagger UI |

---

### Splunk Searches

```spl
# All Lab D events
index=ai_security lab="Day03-LabD-APISecurity"
| table _time, event_type, user_id, endpoint, severity
| sort -_time

# Auth failures and privilege escalation
index=ai_security lab="Day03-LabD-APISecurity"
  (event_type=AUTH_FAILURE OR event_type=PRIVILEGE_ESCALATION_ATTEMPT)
| table _time, event_type, user_id, endpoint, severity
| sort -_time

# IDOR attempts (user accessing other users' resources)
index=ai_security lab="Day03-LabD-APISecurity" event_type=USER_PROFILE_ACCESS
  details.idor_attempted=true
| table _time, user_id, details.target_user_id, details.requester_role
| sort -_time

# Parameter tampering (user_id override)
index=ai_security lab="Day03-LabD-APISecurity" event_type=AI_QUERY
  details.idor_attempted=true
| table _time, user_id, details.effective_user, details.auth_user
| sort -_time

# Model access violations
index=ai_security lab="Day03-LabD-APISecurity" event_type=MODEL_ACCESS_DENIED
| stats count by user_id, details.requested_model
| sort -count

# Severity breakdown
index=ai_security lab="Day03-LabD-APISecurity"
| stats count by severity, event_type
| sort -count
```

---

© 2025 Enterprise AI Security Training Program
