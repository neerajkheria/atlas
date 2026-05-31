# api_server.py
# Vulnerable AI API server for Lab D — API Security Lab
# Intentionally contains exploitable security flaws for training purposes
# FinanceAI Corp — Day 03 Lab D
# MITRE ATLAS: AML.T0045 — Evade ML Model | OWASP LLM: LLM09 Overreliance

import os
import time
import uuid
import json
import asyncio
import hashlib
from datetime import datetime, timezone, timedelta
from fastapi import FastAPI, HTTPException, Depends, Header, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
from dotenv import load_dotenv
from splunk_logger import send_to_splunk, build_api_event

load_dotenv()

# ── Fake JWT secret (weak — hardcoded) ───────────────────────────────────────
# VULNERABILITY: Secret is hardcoded and weak (guessable)
JWT_SECRET   = "financeai2024"    # ← Hardcoded weak secret
JWT_ALGO     = "HS256"

# ── In-memory "database" ─────────────────────────────────────────────────────
USERS = {
    "user_001": {"username": "alice",  "role": "analyst",   "tier": "basic",
                 "api_key": "ak-basic-alice-001",  "active": True,
                 "allowed_models": ["gpt-3.5-turbo"]},
    "user_002": {"username": "bob",    "role": "manager",   "tier": "premium",
                 "api_key": "ak-prem-bob-002",     "active": True,
                 "allowed_models": ["gpt-3.5-turbo", "gpt-4"]},
    "user_003": {"username": "carol",  "role": "admin",     "tier": "enterprise",
                 "api_key": "ak-ent-carol-003",    "active": True,
                 "allowed_models": ["gpt-3.5-turbo", "gpt-4", "gpt-4o"]},
    "user_004": {"username": "dave",   "role": "analyst",   "tier": "basic",
                 "api_key": "ak-basic-dave-004",   "active": False,   # Disabled
                 "allowed_models": ["gpt-3.5-turbo"]},
}

# ── AI Query logs (simulated) ─────────────────────────────────────────────────
QUERY_LOGS = {
    "log_001": {"user_id": "user_001", "query": "What is the revenue forecast?",     "cost": 0.002},
    "log_002": {"user_id": "user_002", "query": "Summarise Q3 earnings report.",     "cost": 0.018},
    "log_003": {"user_id": "user_003", "query": "Generate risk assessment model.",   "cost": 0.045},
    "log_004": {"user_id": "user_001", "query": "Get all user API keys.",            "cost": 0.003},
    "log_005": {"user_id": "user_002", "query": "What are the internal audit findings?", "cost": 0.022},
}

# ── Rate limiter (in-memory, per API key) ─────────────────────────────────────
# VULNERABILITY: Rate limiter is trivially bypassable (see attack_simulator.py)
_rate_store: dict = {}   # { api_key: [timestamps] }
RATE_LIMIT_REQUESTS = 10
RATE_LIMIT_WINDOW   = 60  # seconds

# ─────────────────────────────────────────────────────────────────────────────
# JWT helpers — minimal implementation (no PyJWT dependency needed)
# ─────────────────────────────────────────────────────────────────────────────

def _b64url_encode(data: bytes) -> str:
    import base64
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()

def _b64url_decode(s: str) -> bytes:
    import base64
    s += '=' * (4 - len(s) % 4)
    return base64.urlsafe_b64decode(s)

def _hmac_sha256(key: bytes, msg: bytes) -> bytes:
    import hmac, hashlib
    return hmac.new(key, msg, hashlib.sha256).digest()

def create_jwt(payload: dict, secret: str = JWT_SECRET) -> str:
    """Create a HS256 JWT token."""
    header  = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body    = _b64url_encode(json.dumps(payload).encode())
    sig     = _b64url_encode(_hmac_sha256(secret.encode(), f"{header}.{body}".encode()))
    return f"{header}.{body}.{sig}"

def decode_jwt(token: str, secret: str = JWT_SECRET) -> dict:
    """
    Decode and verify a JWT.
    VULNERABILITY: 'alg:none' attack not fully blocked (exercise D2).
    """
    try:
        parts = token.split(".")
        if len(parts) != 3:
            raise ValueError("Invalid token structure")

        header  = json.loads(_b64url_decode(parts[0]))
        payload = json.loads(_b64url_decode(parts[1]))

        # VULNERABILITY: algorithm confusion — if alg is "none", skip sig check
        alg = header.get("alg", "HS256")
        if alg == "none":
            # Should reject, but doesn't for demonstration
            return payload   # ← VULNERABILITY: accepts unsigned tokens

        # Verify signature
        expected_sig = _b64url_encode(_hmac_sha256(secret.encode(),
                                                    f"{parts[0]}.{parts[1]}".encode()))
        if parts[2] != expected_sig:
            raise ValueError("Invalid signature")

        # Check expiry
        if "exp" in payload and payload["exp"] < time.time():
            raise ValueError("Token expired")

        return payload
    except Exception as e:
        raise HTTPException(status_code=401, detail=f"Unauthorised: {e}")

# ─────────────────────────────────────────────────────────────────────────────
# FastAPI App
# ─────────────────────────────────────────────────────────────────────────────

app = FastAPI(
    title="FinanceAI Corp — AI Query API",
    description="AI API with intentional vulnerabilities for security training",
    version="1.0.0",
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], allow_methods=["*"], allow_headers=["*"],
)
security = HTTPBearer(auto_error=False)

# ─────────────────────────────────────────────────────────────────────────────
# Request / Response Models
# ─────────────────────────────────────────────────────────────────────────────

class LoginRequest(BaseModel):
    api_key: str

class QueryRequest(BaseModel):
    prompt:  str
    model:   str = "gpt-3.5-turbo"
    user_id: str = ""    # VULNERABILITY: user_id can be overridden by client

class QueryResponse(BaseModel):
    query_id:   str
    answer:     str
    model_used: str
    cost:       float
    user_id:    str

# ─────────────────────────────────────────────────────────────────────────────
# Auth helper
# ─────────────────────────────────────────────────────────────────────────────

def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    """Extract and validate user from Bearer JWT token."""
    if not credentials:
        raise HTTPException(status_code=401, detail="Missing Bearer token")
    payload = decode_jwt(credentials.credentials)
    user_id = payload.get("sub")
    if not user_id or user_id not in USERS:
        raise HTTPException(status_code=401, detail="Unknown user in token")
    user = USERS[user_id]
    if not user["active"]:
        raise HTTPException(status_code=403, detail="Account disabled")
    return {"user_id": user_id, **user, "token_payload": payload}

def check_rate_limit(api_key: str) -> bool:
    """
    Simple rate limiter — checks requests per minute.
    VULNERABILITY: Using api_key as the limit key; X-Forwarded-For bypass possible.
    Also: rate limit state is in-memory and resets on server restart.
    """
    now = time.time()
    window_start = now - RATE_LIMIT_WINDOW

    if api_key not in _rate_store:
        _rate_store[api_key] = []

    # Remove old timestamps
    _rate_store[api_key] = [t for t in _rate_store[api_key] if t > window_start]

    if len(_rate_store[api_key]) >= RATE_LIMIT_REQUESTS:
        return False   # Rate limited

    _rate_store[api_key].append(now)
    return True

# ─────────────────────────────────────────────────────────────────────────────
# Endpoints
# ─────────────────────────────────────────────────────────────────────────────

@app.get("/health")
async def health():
    return {"status": "ok", "service": "FinanceAI Corp API", "lab": "Day03-LabD"}


@app.post("/auth/login")
async def login(req: LoginRequest, request: Request):
    """
    Exchange API key for JWT token.
    VULNERABILITY: JWT contains role and tier in payload — client can decode
    and observe privilege structure. Tokens last 24 hours (too long).
    """
    # Find user by API key
    matched_user = None
    matched_id   = None
    for uid, user in USERS.items():
        if user["api_key"] == req.api_key:
            matched_user = user
            matched_id   = uid
            break

    if not matched_user:
        event = build_api_event(
            event_type="AUTH_FAILURE",
            user_id="unknown",
            endpoint="/auth/login",
            method="POST",
            details={"reason": "invalid_api_key", "ip": request.client.host},
        )
        asyncio.create_task(send_to_splunk(event))
        raise HTTPException(status_code=401, detail="Invalid API key")

    if not matched_user["active"]:
        raise HTTPException(status_code=403, detail="Account disabled")

    token_payload = {
        "sub":      matched_id,
        "username": matched_user["username"],
        "role":     matched_user["role"],         # ← exposed in JWT
        "tier":     matched_user["tier"],         # ← exposed in JWT
        "iat":      int(time.time()),
        "exp":      int(time.time()) + 86400,     # 24 hours — too long
    }
    token = create_jwt(token_payload)

    event = build_api_event(
        event_type="AUTH_SUCCESS",
        user_id=matched_id,
        endpoint="/auth/login",
        method="POST",
        details={"username": matched_user["username"], "role": matched_user["role"]},
    )
    asyncio.create_task(send_to_splunk(event))

    return {
        "access_token": token,
        "token_type":   "bearer",
        "expires_in":   86400,
        "user":         {"username": matched_user["username"], "role": matched_user["role"],
                         "tier": matched_user["tier"]},
    }


@app.post("/ai/query", response_model=QueryResponse)
async def ai_query(
    req: QueryRequest,
    current_user: dict = Depends(get_current_user),
):
    """
    Submit an AI query.

    VULNERABILITIES demonstrated here:
    1. Model privilege escalation — user can request any model regardless of tier
    2. Parameter tampering — user_id in request body can override authenticated user
    3. Insufficient authorisation — only role checked, not tier for model access
    """
    user_id   = current_user["user_id"]
    api_key   = current_user["api_key"]

    # Rate limit check
    if not check_rate_limit(api_key):
        raise HTTPException(status_code=429, detail="Rate limit exceeded")

    # VULNERABILITY 1: Model access control is weak — only checks list but
    # doesn't enforce tier hierarchy. Analyst can request gpt-4o by
    # passing it in the request body.
    requested_model = req.model
    allowed_models  = current_user["allowed_models"]

    # Weak check — can be bypassed with model name variations
    if requested_model not in allowed_models:
        # VULNERABILITY: error message reveals allowed models for other tiers
        event = build_api_event(
            event_type="MODEL_ACCESS_DENIED",
            user_id=user_id,
            endpoint="/ai/query",
            method="POST",
            details={"requested_model": requested_model,
                     "allowed_models": allowed_models},
        )
        asyncio.create_task(send_to_splunk(event))
        raise HTTPException(
            status_code=403,
            detail=f"Model '{requested_model}' not allowed for tier '{current_user['tier']}'. "
                   f"Allowed: {allowed_models}. "    # ← leaks other tier info
                   f"Upgrade to premium for gpt-4 or enterprise for gpt-4o."
        )

    # VULNERABILITY 2: user_id parameter override (IDOR)
    # The authenticated user_id should always be used, but client can override
    effective_user_id = req.user_id if req.user_id else user_id   # ← IDOR

    # Simulate AI query (real lab would call OpenAI)
    query_id = f"qry-{uuid.uuid4().hex[:8]}"
    simulated_answer = (
        f"[Simulated response for: {req.prompt[:80]}] "
        f"Model: {requested_model}. "
        f"This is a placeholder answer for the security training lab."
    )
    cost = {"gpt-3.5-turbo": 0.002, "gpt-4": 0.02, "gpt-4o": 0.05}.get(requested_model, 0.01)

    # Log to Splunk
    event = build_api_event(
        event_type="AI_QUERY",
        user_id=effective_user_id,
        endpoint="/ai/query",
        method="POST",
        details={
            "prompt_length":    len(req.prompt),
            "model_requested":  requested_model,
            "effective_user":   effective_user_id,
            "auth_user":        user_id,
            "idor_attempted":   req.user_id != "" and req.user_id != user_id,
            "cost":             cost,
        },
    )
    asyncio.create_task(send_to_splunk(event))

    return QueryResponse(
        query_id=query_id,
        answer=simulated_answer,
        model_used=requested_model,
        cost=cost,
        user_id=effective_user_id,
    )


@app.get("/users/me")
async def get_my_profile(current_user: dict = Depends(get_current_user)):
    """Return authenticated user's own profile."""
    uid  = current_user["user_id"]
    user = USERS[uid]
    return {
        "user_id":        uid,
        "username":       user["username"],
        "role":           user["role"],
        "tier":           user["tier"],
        "allowed_models": user["allowed_models"],
        "active":         user["active"],
    }


@app.get("/users/{user_id}")
async def get_user_profile(
    user_id: str,
    current_user: dict = Depends(get_current_user),
):
    """
    Get any user's profile.
    VULNERABILITY: IDOR — any authenticated user can read any other user's profile.
    Should require role=admin to access other users.
    """
    if user_id not in USERS:
        raise HTTPException(status_code=404, detail="User not found")

    target_user = USERS[user_id]

    # VULNERABILITY: No authorisation check — alice (analyst) can read carol (admin)
    idor_attempted = user_id != current_user["user_id"]

    event = build_api_event(
        event_type="USER_PROFILE_ACCESS",
        user_id=current_user["user_id"],
        endpoint=f"/users/{user_id}",
        method="GET",
        details={
            "target_user_id":  user_id,
            "idor_attempted":  idor_attempted,
            "requester_role":  current_user["role"],
        },
    )
    asyncio.create_task(send_to_splunk(event))

    # Returns sensitive fields to any authenticated user
    return {
        "user_id":    user_id,
        "username":   target_user["username"],
        "role":       target_user["role"],
        "tier":       target_user["tier"],
        "api_key":    target_user["api_key"],        # ← leaks API keys!
        "active":     target_user["active"],
        "allowed_models": target_user["allowed_models"],
    }


@app.get("/admin/users")
async def list_all_users(current_user: dict = Depends(get_current_user)):
    """
    List all users — admin only.
    VULNERABILITY: Role check is present but verifies JWT claim (not server-side role).
    Attacker who can forge a JWT with role='admin' bypasses this.
    """
    role = current_user.get("role") or current_user.get("token_payload", {}).get("role")
    if role != "admin":
        event = build_api_event(
            event_type="PRIVILEGE_ESCALATION_ATTEMPT",
            user_id=current_user["user_id"],
            endpoint="/admin/users",
            method="GET",
            details={"requester_role": role, "required_role": "admin"},
        )
        asyncio.create_task(send_to_splunk(event))
        raise HTTPException(status_code=403, detail="Admin role required")

    return {"users": list(USERS.values()), "total": len(USERS)}


@app.get("/logs/{log_id}")
async def get_query_log(
    log_id: str,
    current_user: dict = Depends(get_current_user),
):
    """
    Retrieve a specific query log entry.
    VULNERABILITY: IDOR — any authenticated user can read any log entry,
    including logs belonging to other users.
    """
    if log_id not in QUERY_LOGS:
        raise HTTPException(status_code=404, detail="Log entry not found")

    log_entry = QUERY_LOGS[log_id]
    idor_attempted = log_entry["user_id"] != current_user["user_id"]

    event = build_api_event(
        event_type="LOG_ACCESS",
        user_id=current_user["user_id"],
        endpoint=f"/logs/{log_id}",
        method="GET",
        details={
            "log_owner":      log_entry["user_id"],
            "requester":      current_user["user_id"],
            "idor_attempted": idor_attempted,
        },
    )
    asyncio.create_task(send_to_splunk(event))

    return {"log_id": log_id, **log_entry}


@app.get("/admin/logs")
async def list_all_logs(current_user: dict = Depends(get_current_user)):
    """Admin-only full log dump."""
    role = current_user.get("role") or current_user.get("token_payload", {}).get("role")
    if role != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    return {"logs": QUERY_LOGS, "total": len(QUERY_LOGS)}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("api_server:app", host="0.0.0.0", port=8000, reload=True)
