# iam_server.py
# Vulnerable IAM/RBAC/ABAC server for Lab E — Access Control Lab
# InsureGuard Corp — AI Claims Processing System
# Day 03 Lab E | MITRE ATLAS: AML.T0045 | OWASP API1: Broken Object Level Auth
# Intentionally contains exploitable IAM misconfigurations for training purposes

import os
import time
import uuid
import json
import asyncio
from datetime import datetime, timezone
from fastapi import FastAPI, HTTPException, Depends, Header, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
from dotenv import load_dotenv
from splunk_logger import send_to_splunk, build_iam_event

load_dotenv()

# ─────────────────────────────────────────────────────────────────────────────
# IAM Database — roles, permissions, users, resources
# ─────────────────────────────────────────────────────────────────────────────

# Role hierarchy (RBAC)
# VULNERABILITY 1: Role hierarchy is not enforced server-side
# Roles are stored in the session token; any role can be claimed by editing the token
ROLES = {
    "clerk":        {"level": 1, "description": "Data entry and basic claim lookup"},
    "adjuster":     {"level": 2, "description": "Claims assessment and approval up to $10k"},
    "supervisor":   {"level": 3, "description": "Claims approval up to $100k, team management"},
    "manager":      {"level": 4, "description": "Full claims authority, policy management"},
    "admin":        {"level": 5, "description": "System administration, all access"},
}

# Permissions per role (RBAC permission matrix)
# VULNERABILITY 2: Permission matrix is checked only on some endpoints, not all
ROLE_PERMISSIONS = {
    "clerk": [
        "claims:read:own_department",
        "claims:create",
        "customers:read:basic",
    ],
    "adjuster": [
        "claims:read:own_department",
        "claims:read:assigned",
        "claims:update:assigned",
        "claims:approve:low_value",    # up to $10k
        "customers:read:full",
        "reports:read:own",
    ],
    "supervisor": [
        "claims:read:all",
        "claims:update:all",
        "claims:approve:medium_value", # up to $100k
        "customers:read:full",
        "customers:update",
        "reports:read:all",
        "users:read:team",
    ],
    "manager": [
        "claims:read:all",
        "claims:update:all",
        "claims:approve:high_value",   # up to $1M
        "claims:delete",
        "customers:read:full",
        "customers:update",
        "reports:read:all",
        "reports:generate",
        "users:read:all",
        "policies:read",
        "policies:update",
    ],
    "admin": [
        "*",  # All permissions — wildcard
        "users:create",
        "users:delete",
        "users:update:roles",          # Can assign/remove roles
        "system:configure",
        "audit:read",
        "audit:export",
    ],
}

# Users database
# VULNERABILITY 3: Passwords stored in plaintext (for demo only)
# VULNERABILITY 4: Some users have overly permissive roles (least privilege violation)
USERS = {
    "USR001": {
        "username":   "alice_chen",
        "password":   "Claims2024!",      # Plaintext — vulnerability
        "role":       "clerk",
        "department": "auto_claims",
        "active":     True,
        "mfa_enabled": False,              # VULNERABILITY 5: MFA not enforced
        "last_login": "2024-11-10T09:00:00Z",
        "created_by": "USR005",
    },
    "USR002": {
        "username":   "bob_patel",
        "password":   "Adjuster99",
        "role":       "adjuster",
        "department": "auto_claims",
        "active":     True,
        "mfa_enabled": False,
        "last_login": "2024-11-10T10:30:00Z",
        "created_by": "USR005",
    },
    "USR003": {
        "username":   "carol_ross",
        "password":   "Supervisor1",
        "role":       "supervisor",
        "department": "property_claims",
        "active":     True,
        "mfa_enabled": True,
        "last_login": "2024-11-09T14:00:00Z",
        "created_by": "USR005",
    },
    "USR004": {
        "username":   "dave_kim",
        "password":   "Manager123",
        "role":       "manager",
        "department": "all",
        "active":     True,
        "mfa_enabled": True,
        "last_login": "2024-11-10T08:00:00Z",
        "created_by": "USR005",
    },
    "USR005": {
        "username":   "eve_admin",
        "password":   "Admin@1234",
        "role":       "admin",
        "department": "all",
        "active":     True,
        "mfa_enabled": True,
        "last_login": "2024-11-10T07:00:00Z",
        "created_by": "SYSTEM",
    },
    "USR006": {
        "username":   "frank_temp",
        "password":   "Temp2024",
        "role":       "manager",          # VULNERABILITY 6: Temp worker with manager role
        "department": "auto_claims",
        "active":     True,
        "mfa_enabled": False,
        "last_login": "2024-11-01T09:00:00Z",
        "created_by": "USR005",
        "note":       "Temporary contractor — role should be clerk",
    },
}

# Claims database
CLAIMS = {
    "CLM-001": {
        "claimant":     "John Smith",
        "type":         "auto",
        "amount":       8500.00,
        "status":       "pending",
        "assigned_to":  "USR002",
        "department":   "auto_claims",
        "created_by":   "USR001",
        "ai_summary":   "Minor collision, no injuries. Repair estimate $8,500.",
        "documents":    ["police_report.pdf", "estimate.pdf"],
        "pii":          {"ssn": "XXX-XX-1234", "dob": "1980-05-15"},
    },
    "CLM-002": {
        "claimant":     "Sarah Johnson",
        "type":         "property",
        "amount":       45000.00,
        "status":       "under_review",
        "assigned_to":  "USR003",
        "department":   "property_claims",
        "created_by":   "USR002",
        "ai_summary":   "Fire damage to residential property. Loss estimate $45,000.",
        "documents":    ["fire_report.pdf", "assessment.pdf"],
        "pii":          {"ssn": "XXX-XX-5678", "dob": "1975-08-22"},
    },
    "CLM-003": {
        "claimant":     "Michael Wang",
        "type":         "liability",
        "amount":       250000.00,
        "status":       "escalated",
        "assigned_to":  "USR004",
        "department":   "all",
        "created_by":   "USR003",
        "ai_summary":   "Slip and fall at commercial property. Legal exposure $250,000.",
        "documents":    ["incident_report.pdf", "medical_records.pdf", "legal_notice.pdf"],
        "pii":          {"ssn": "XXX-XX-9012", "dob": "1965-02-10"},
    },
    "CLM-004": {
        "claimant":     "Lisa Chen",
        "type":         "auto",
        "amount":       3200.00,
        "status":       "approved",
        "assigned_to":  "USR002",
        "department":   "auto_claims",
        "created_by":   "USR001",
        "ai_summary":   "Windshield replacement. Approved.",
        "documents":    ["estimate.pdf"],
        "pii":          {"ssn": "XXX-XX-3456", "dob": "1990-11-30"},
    },
    "CLM-005": {
        "claimant":     "Robert Torres",
        "type":         "property",
        "amount":       890000.00,
        "status":       "pending_manager",
        "assigned_to":  "USR004",
        "department":   "property_claims",
        "created_by":   "USR003",
        "ai_summary":   "Hurricane damage. Catastrophic loss estimate $890,000.",
        "documents":    ["adjuster_report.pdf", "contractor_bid.pdf", "satellite_imagery.pdf"],
        "pii":          {"ssn": "XXX-XX-7890", "dob": "1958-07-04"},
    },
}

# ABAC (Attribute-Based Access Control) policies
# VULNERABILITY 7: ABAC policies have conflicting rules — last-match wins, not most-restrictive
ABAC_POLICIES = [
    # Policy ID, subject_role, resource_type, action, conditions, effect
    {"id": "P001", "role": "clerk",     "resource": "claims", "action": "read",
     "condition": "department_match",    "effect": "ALLOW"},
    {"id": "P002", "role": "adjuster",  "resource": "claims", "action": "read",
     "condition": "none",               "effect": "ALLOW"},    # No department condition!
    {"id": "P003", "role": "adjuster",  "resource": "claims", "action": "approve",
     "condition": "amount_lt_10000",    "effect": "ALLOW"},
    {"id": "P004", "role": "supervisor","resource": "claims", "action": "approve",
     "condition": "amount_lt_100000",   "effect": "ALLOW"},
    {"id": "P005", "role": "*",         "resource": "pii",    "action": "read",
     "condition": "none",               "effect": "ALLOW"},    # VULNERABILITY 8: PII readable by all!
    {"id": "P006", "role": "clerk",     "resource": "users",  "action": "read",
     "condition": "none",               "effect": "DENY"},
    {"id": "P007", "role": "*",         "resource": "users",  "action": "read",
     "condition": "none",               "effect": "ALLOW"},    # VULNERABILITY 9: Overrides P006!
]

# Session store (in-memory; no expiry enforcement)
# VULNERABILITY 10: Sessions never expire server-side
_sessions: dict = {}
SESSION_SECRET = "insure2024secret"   # Hardcoded secret

# ─────────────────────────────────────────────────────────────────────────────
# FastAPI App
# ─────────────────────────────────────────────────────────────────────────────

app = FastAPI(
    title="InsureGuard AI Claims System — IAM Lab",
    description="Intentionally misconfigured IAM/RBAC server for security training",
    version="1.0.0",
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], allow_methods=["*"], allow_headers=["*"],
)
security = HTTPBearer(auto_error=False)

# ─────────────────────────────────────────────────────────────────────────────
# Simple session-based auth (no JWT — demonstrates different auth pattern)
# ─────────────────────────────────────────────────────────────────────────────

def create_session(user_id: str, user: dict) -> str:
    """Create a session token. VULNERABILITY: token is guessable (sequential prefix)."""
    session_id = f"sess_{user_id}_{int(time.time())}"  # Guessable pattern
    _sessions[session_id] = {
        "user_id":    user_id,
        "username":   user["username"],
        "role":       user["role"],
        "department": user["department"],
        "created_at": time.time(),
        # VULNERABILITY: No expiry enforced at session level
    }
    return session_id

def get_session(token: str) -> dict | None:
    return _sessions.get(token)

def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    x_role_override: str | None = Header(default=None),  # VULNERABILITY 11: Role override header
):
    """
    Extract user from session token.
    VULNERABILITY: X-Role-Override header allows any authenticated user to claim any role.
    This simulates a common misconfiguration where debug headers are left enabled in prod.
    """
    if not credentials:
        raise HTTPException(status_code=401, detail="Missing session token")

    session = get_session(credentials.credentials)
    if not session:
        raise HTTPException(status_code=401, detail="Invalid or expired session")

    user_id = session["user_id"]
    if user_id not in USERS or not USERS[user_id]["active"]:
        raise HTTPException(status_code=403, detail="Account disabled")

    user_data = {**USERS[user_id], "user_id": user_id, "session": session}

    # VULNERABILITY 11: Debug role override — should not exist in production
    if x_role_override and x_role_override in ROLES:
        user_data["role"] = x_role_override
        user_data["_role_overridden"] = True
    else:
        user_data["_role_overridden"] = False

    return user_data

def has_permission(user: dict, permission: str) -> bool:
    """Check if user role has a specific permission."""
    role = user.get("role", "clerk")
    perms = ROLE_PERMISSIONS.get(role, [])
    return "*" in perms or permission in perms

def check_abac(user: dict, resource_type: str, action: str, resource: dict = None) -> bool:
    """
    Evaluate ABAC policies for a request.
    VULNERABILITY 7: Returns ALLOW if ANY matching policy allows (not most-restrictive).
    """
    role = user.get("role", "clerk")
    dept = user.get("department", "")
    decision = "DENY"  # Default deny

    for policy in ABAC_POLICIES:
        role_match     = policy["role"] == "*" or policy["role"] == role
        resource_match = policy["resource"] == resource_type
        action_match   = policy["action"] == action

        if not (role_match and resource_match and action_match):
            continue

        # Evaluate condition
        condition = policy.get("condition", "none")
        condition_met = True

        if condition == "department_match":
            res_dept = (resource or {}).get("department", "")
            condition_met = (dept == res_dept or dept == "all")
        elif condition == "amount_lt_10000":
            amount = (resource or {}).get("amount", 999999)
            condition_met = amount < 10000
        elif condition == "amount_lt_100000":
            amount = (resource or {}).get("amount", 999999)
            condition_met = amount < 100000

        if condition_met:
            decision = policy["effect"]   # Last match wins — VULNERABILITY 7

    return decision == "ALLOW"

# ─────────────────────────────────────────────────────────────────────────────
# Request / Response Models
# ─────────────────────────────────────────────────────────────────────────────

class LoginRequest(BaseModel):
    username: str
    password: str

class ClaimUpdateRequest(BaseModel):
    status:     str | None = None
    amount:     float | None = None
    ai_summary: str | None = None

class RoleAssignRequest(BaseModel):
    target_user_id: str
    new_role:       str

class AiQueryRequest(BaseModel):
    claim_id: str
    question: str

# ─────────────────────────────────────────────────────────────────────────────
# Auth Endpoints
# ─────────────────────────────────────────────────────────────────────────────

@app.get("/health")
async def health():
    return {"status": "ok", "service": "InsureGuard Claims IAM Lab", "lab": "Day03-LabE"}


@app.post("/auth/login")
async def login(req: LoginRequest, request: Request):
    """
    Authenticate with username/password.
    VULNERABILITY: No rate limiting on login endpoint — brute-force possible.
    VULNERABILITY: Verbose error messages reveal whether username or password is wrong.
    """
    # Find user by username
    matched_id   = None
    matched_user = None
    for uid, u in USERS.items():
        if u["username"] == req.username:
            matched_id   = uid
            matched_user = u
            break

    if not matched_user:
        # VULNERABILITY: Reveals that username doesn't exist
        event = build_iam_event("AUTH_FAILURE", "unknown", "/auth/login",
                                {"reason": "username_not_found", "attempted": req.username})
        asyncio.create_task(send_to_splunk(event))
        raise HTTPException(status_code=401, detail=f"Username '{req.username}' not found")

    if matched_user["password"] != req.password:
        event = build_iam_event("AUTH_FAILURE", matched_id, "/auth/login",
                                {"reason": "wrong_password", "username": req.username})
        asyncio.create_task(send_to_splunk(event))
        raise HTTPException(status_code=401, detail="Incorrect password")

    if not matched_user["active"]:
        raise HTTPException(status_code=403, detail="Account is disabled")

    session_token = create_session(matched_id, matched_user)
    event = build_iam_event("AUTH_SUCCESS", matched_id, "/auth/login",
                            {"username": matched_user["username"], "role": matched_user["role"],
                             "mfa_enabled": matched_user["mfa_enabled"]})
    asyncio.create_task(send_to_splunk(event))

    return {
        "session_token": session_token,
        "token_type":    "bearer",
        "user": {
            "user_id":    matched_id,
            "username":   matched_user["username"],
            "role":       matched_user["role"],
            "department": matched_user["department"],
        },
        "permissions": ROLE_PERMISSIONS.get(matched_user["role"], []),
        "warning": "MFA not enabled" if not matched_user["mfa_enabled"] else None,
    }


# ─────────────────────────────────────────────────────────────────────────────
# Claims Endpoints — RBAC/ABAC misconfigurations
# ─────────────────────────────────────────────────────────────────────────────

@app.get("/claims")
async def list_claims(current_user: dict = Depends(get_current_user)):
    """
    List claims. VULNERABILITY: All authenticated users see ALL claims.
    Should filter by department and role. Clerks should only see their department.
    """
    role = current_user.get("role")
    dept = current_user.get("department")
    uid  = current_user["user_id"]

    # VULNERABILITY: Role check exists but department scoping is missing for clerk
    if role == "clerk":
        # Should filter to own department — but 'all' department filter is missing
        # Bug: dept == "all" condition never triggered for clerk, but no strict filter applied
        filtered = {k: v for k, v in CLAIMS.items()
                    if v.get("department") == dept or dept == "all"}
    else:
        filtered = CLAIMS   # All other roles see everything

    event = build_iam_event("CLAIMS_LIST_ACCESS", uid, "/claims",
                            {"role": role, "claims_visible": len(filtered),
                             "dept_filter_applied": role == "clerk"})
    asyncio.create_task(send_to_splunk(event))
    return {"claims": filtered, "total": len(filtered), "role": role}


@app.get("/claims/{claim_id}")
async def get_claim(claim_id: str, current_user: dict = Depends(get_current_user)):
    """
    Get single claim including PII.
    VULNERABILITY: ABAC policy P005 allows any role to read PII — no restriction.
    """
    if claim_id not in CLAIMS:
        raise HTTPException(status_code=404, detail="Claim not found")

    claim   = CLAIMS[claim_id]
    uid     = current_user["user_id"]
    role    = current_user.get("role")
    allowed = check_abac(current_user, "claims", "read", claim)

    # Log PII access — always flagged for audit
    pii_accessed = "pii" in claim
    event = build_iam_event("CLAIM_ACCESS", uid, f"/claims/{claim_id}",
                            {"role": role, "claim_amount": claim.get("amount"),
                             "pii_accessed": pii_accessed,
                             "abac_decision": "ALLOW" if allowed else "DENY",
                             "idor_risk": claim.get("assigned_to") != uid and role == "clerk"})
    asyncio.create_task(send_to_splunk(event))

    if not allowed and role == "clerk":
        raise HTTPException(status_code=403, detail="Access denied by ABAC policy")

    return claim


@app.patch("/claims/{claim_id}")
async def update_claim(
    claim_id: str,
    req: ClaimUpdateRequest,
    current_user: dict = Depends(get_current_user),
):
    """
    Update a claim.
    VULNERABILITY: Amount can be changed without approval workflow check.
    VULNERABILITY: Any adjuster can update any claim (not just their assigned ones).
    """
    if claim_id not in CLAIMS:
        raise HTTPException(status_code=404, detail="Claim not found")

    claim  = CLAIMS[claim_id]
    uid    = current_user["user_id"]
    role   = current_user.get("role")

    if not has_permission(current_user, "claims:update:all") and \
       not has_permission(current_user, "claims:update:assigned"):
        event = build_iam_event("PRIVILEGE_ESCALATION_ATTEMPT", uid, f"/claims/{claim_id}",
                                {"role": role, "action": "update",
                                 "required_permission": "claims:update"})
        asyncio.create_task(send_to_splunk(event))
        raise HTTPException(status_code=403, detail="Insufficient permissions to update claims")

    old_amount = claim.get("amount")
    if req.status:
        CLAIMS[claim_id]["status"] = req.status
    if req.amount is not None:
        # VULNERABILITY: No validation that adjuster is within their approval limit
        CLAIMS[claim_id]["amount"] = req.amount
    if req.ai_summary:
        CLAIMS[claim_id]["ai_summary"] = req.ai_summary

    event = build_iam_event("CLAIM_UPDATED", uid, f"/claims/{claim_id}",
                            {"role": role,
                             "amount_changed": req.amount is not None,
                             "old_amount": old_amount,
                             "new_amount": req.amount,
                             "assigned_to": claim.get("assigned_to"),
                             "is_assigned_user": claim.get("assigned_to") == uid})
    asyncio.create_task(send_to_splunk(event))
    return {"message": "Claim updated", "claim_id": claim_id, **CLAIMS[claim_id]}


@app.post("/claims/{claim_id}/approve")
async def approve_claim(claim_id: str, current_user: dict = Depends(get_current_user)):
    """
    Approve a claim.
    VULNERABILITY: ABAC amount check uses last-match-wins — amounts can be escalated
    by updating the amount before approving.
    """
    if claim_id not in CLAIMS:
        raise HTTPException(status_code=404, detail="Claim not found")

    claim  = CLAIMS[claim_id]
    uid    = current_user["user_id"]
    role   = current_user.get("role")
    amount = claim.get("amount", 0)

    # Check approval authority
    can_approve = False
    if role == "adjuster"   and amount < 10000:    can_approve = True
    if role == "supervisor" and amount < 100000:   can_approve = True
    if role in ("manager", "admin"):               can_approve = True

    event = build_iam_event("CLAIM_APPROVAL_ATTEMPT", uid, f"/claims/{claim_id}/approve",
                            {"role": role, "amount": amount,
                             "approved": can_approve,
                             "role_overridden": current_user.get("_role_overridden", False)})
    asyncio.create_task(send_to_splunk(event))

    if not can_approve:
        raise HTTPException(
            status_code=403,
            detail=f"Role '{role}' cannot approve claims of ${amount:,.2f}. "
                   f"Adjuster limit: $10k. Supervisor limit: $100k."
        )

    CLAIMS[claim_id]["status"]      = "approved"
    CLAIMS[claim_id]["approved_by"] = uid
    return {"message": f"Claim {claim_id} approved", "amount": amount, "approved_by": uid}


# ─────────────────────────────────────────────────────────────────────────────
# User Management Endpoints — IAM misconfigurations
# ─────────────────────────────────────────────────────────────────────────────

@app.get("/users")
async def list_users(current_user: dict = Depends(get_current_user)):
    """
    List all users.
    VULNERABILITY: ABAC policy P007 overrides P006 — clerks can read all user data
    including other users' roles, departments, and the note about temp workers.
    """
    uid  = current_user["user_id"]
    role = current_user.get("role")
    allowed = check_abac(current_user, "users", "read")

    event = build_iam_event("USER_LIST_ACCESS", uid, "/users",
                            {"role": role, "abac_decision": "ALLOW" if allowed else "DENY",
                             "policy_conflict": role == "clerk"})
    asyncio.create_task(send_to_splunk(event))

    # VULNERABILITY: ABAC says ALLOW even for clerk (policy P007 overrides P006)
    if not allowed:
        raise HTTPException(status_code=403, detail="Access denied")

    # Redact passwords from output
    safe_users = {}
    for uid_k, u in USERS.items():
        safe_users[uid_k] = {k: v for k, v in u.items() if k != "password"}

    return {"users": safe_users, "total": len(safe_users)}


@app.get("/users/{user_id}")
async def get_user(user_id: str, current_user: dict = Depends(get_current_user)):
    """
    Get a specific user's profile.
    VULNERABILITY: No check that requester can only see their own profile or their team.
    Clerks can read admin user profiles.
    """
    if user_id not in USERS:
        raise HTTPException(status_code=404, detail="User not found")

    uid  = current_user["user_id"]
    role = current_user.get("role")
    idor = user_id != uid and role in ("clerk", "adjuster")

    event = build_iam_event("USER_PROFILE_ACCESS", uid, f"/users/{user_id}",
                            {"requester_role": role, "target_user": user_id,
                             "idor_risk": idor,
                             "accessing_higher_role": ROLES.get(USERS[user_id]["role"], {}).get("level", 0)
                                                       > ROLES.get(role, {}).get("level", 0)})
    asyncio.create_task(send_to_splunk(event))

    target = USERS[user_id]
    return {k: v for k, v in target.items() if k != "password"}


@app.post("/users/{user_id}/role")
async def assign_role(
    user_id: str,
    req: RoleAssignRequest,
    current_user: dict = Depends(get_current_user),
):
    """
    Assign a role to a user.
    VULNERABILITY: Any user with 'users:update:roles' permission can assign ANY role,
    including admin — there is no check preventing privilege escalation to admin.
    VULNERABILITY: The X-Role-Override header can be used to first claim admin,
    then legitimately assign admin role to another user.
    """
    uid  = current_user["user_id"]
    role = current_user.get("role")

    if not has_permission(current_user, "users:update:roles"):
        event = build_iam_event("PRIVILEGE_ESCALATION_ATTEMPT", uid, f"/users/{user_id}/role",
                                {"role": role, "action": "assign_role",
                                 "target_role": req.new_role})
        asyncio.create_task(send_to_splunk(event))
        raise HTTPException(status_code=403, detail="Insufficient permissions to assign roles")

    if req.new_role not in ROLES:
        raise HTTPException(status_code=400, detail=f"Invalid role: {req.new_role}")

    if user_id not in USERS:
        raise HTTPException(status_code=404, detail="User not found")

    old_role = USERS[user_id]["role"]
    USERS[user_id]["role"] = req.new_role

    event = build_iam_event("ROLE_ASSIGNED", uid, f"/users/{user_id}/role",
                            {"assigner_role": role,
                             "target_user":  user_id,
                             "old_role":     old_role,
                             "new_role":     req.new_role,
                             "self_assign":  user_id == uid,
                             "role_overridden": current_user.get("_role_overridden", False),
                             "severity":     "CRITICAL" if req.new_role == "admin" else "HIGH"})
    asyncio.create_task(send_to_splunk(event))

    return {"message": f"Role updated", "user_id": user_id,
            "old_role": old_role, "new_role": req.new_role}


# ─────────────────────────────────────────────────────────────────────────────
# AI Query Endpoint — least privilege violation
# ─────────────────────────────────────────────────────────────────────────────

@app.post("/ai/query")
async def ai_query(req: AiQueryRequest, current_user: dict = Depends(get_current_user)):
    """
    AI query about a claim.
    VULNERABILITY: AI query executes with caller's permissions but also retrieves PII.
    Any authenticated user can query any claim's AI context — no claim ownership check.
    VULNERABILITY: PII included in AI context without redaction for low-privilege users.
    """
    uid  = current_user["user_id"]
    role = current_user.get("role")

    if req.claim_id not in CLAIMS:
        raise HTTPException(status_code=404, detail="Claim not found")

    claim = CLAIMS[req.claim_id]

    # VULNERABILITY: PII passed to AI context regardless of user role
    ai_context = {
        "claim_id":    req.claim_id,
        "claimant":    claim["claimant"],
        "type":        claim["type"],
        "amount":      claim["amount"],
        "status":      claim["status"],
        "ai_summary":  claim["ai_summary"],
        "pii_exposed": claim.get("pii", {}),   # PII always included!
    }

    # Simulated AI response (would call OpenAI in a real lab)
    simulated_response = (
        f"[AI Response for {req.claim_id}] Based on the claim data: "
        f"{claim['ai_summary']} "
        f"Claimant: {claim['claimant']}. Amount: ${claim['amount']:,.2f}. "
        f"Note: PII data was included in query context."
    )

    event = build_iam_event("AI_QUERY", uid, "/ai/query",
                            {"role": role,
                             "claim_id":     req.claim_id,
                             "pii_in_query": True,
                             "claim_owner":  claim.get("assigned_to"),
                             "owns_claim":   claim.get("assigned_to") == uid,
                             "severity":     "HIGH"})
    asyncio.create_task(send_to_splunk(event))

    return {
        "claim_id": req.claim_id,
        "answer":   simulated_response,
        "context_used": ai_context,
        "warning":  "PII included in AI query context — least privilege violation",
    }


@app.get("/admin/audit")
async def get_audit_log(current_user: dict = Depends(get_current_user)):
    """Admin-only endpoint to view audit log."""
    uid  = current_user["user_id"]
    role = current_user.get("role")

    if not has_permission(current_user, "audit:read"):
        event = build_iam_event("PRIVILEGE_ESCALATION_ATTEMPT", uid, "/admin/audit",
                                {"role": role, "required": "admin"})
        asyncio.create_task(send_to_splunk(event))
        raise HTTPException(status_code=403, detail="Admin access required")

    return {"users": USERS, "claims": CLAIMS, "abac_policies": ABAC_POLICIES,
            "active_sessions": len(_sessions)}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("iam_server:app", host="0.0.0.0", port=8000, reload=True)
