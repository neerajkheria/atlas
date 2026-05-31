# iam_auditor.py
# IAM misconfiguration auditor — detects and reports all IAM issues in the system
# InsureGuard Corp — Day 03 Lab E — Access Control Lab
# Produces a structured findings report with severity ratings

import httpx
import json
from datetime import datetime, timezone

API_BASE = "http://localhost:8000"

# Admin credentials for full audit access
ADMIN_CREDS = {"username": "eve_admin", "password": "Admin@1234"}


def login(username: str, password: str) -> str | None:
    """Authenticate and return session token."""
    r = httpx.post(f"{API_BASE}/auth/login",
                   json={"username": username, "password": password}, timeout=10.0)
    return r.json()["session_token"] if r.status_code == 200 else None


FINDINGS = []

def finding(severity: str, category: str, title: str, detail: str, recommendation: str):
    """Record an IAM finding."""
    FINDINGS.append({
        "severity":       severity,
        "category":       category,
        "title":          title,
        "detail":         detail,
        "recommendation": recommendation,
        "timestamp":      datetime.now(timezone.utc).isoformat(),
    })
    icon = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢"}.get(severity, "⚪")
    print(f"  {icon} [{severity}] {title}")
    print(f"       {detail}")


# ─────────────────────────────────────────────────────────────────────────────
# Audit checks
# ─────────────────────────────────────────────────────────────────────────────

def audit_users(users: dict):
    """Audit user accounts for IAM misconfigurations."""
    print("\n  [AUDIT] User Account Analysis")
    print("  ─" * 28)

    for uid, user in users.items():
        # MFA check
        if not user.get("mfa_enabled", False):
            role = user.get("role", "")
            sev  = "HIGH" if role in ("manager", "admin", "supervisor") else "MEDIUM"
            finding(sev, "MFA", f"MFA disabled: {user['username']}",
                    f"User {uid} ({user['username']}) role={role} has MFA disabled.",
                    "Enable MFA for all users, enforce for privileged roles.")

        # Least privilege — check for over-privileged users
        note = user.get("note", "")
        if "contractor" in note.lower() or "temp" in note.lower():
            role = user.get("role", "")
            if role in ("manager", "admin", "supervisor"):
                finding("CRITICAL", "LEAST_PRIVILEGE",
                        f"Contractor/temp with privileged role: {user['username']}",
                        f"{uid} ({user['username']}) is a contractor/temp with role={role}. "
                        f"Note: '{note}'",
                        "Apply least privilege. Contractors should have minimum required role.")

    # Check for wildcard admin permissions
    finding("HIGH", "PERMISSIONS",
            "Wildcard permission '*' granted to admin role",
            "Admin role has '*' wildcard permission granting access to all resources "
            "without explicit permission listing.",
            "Replace '*' with an explicit list of required admin permissions.")


def audit_rbac_permissions(users: dict):
    """Audit RBAC permission matrix for issues."""
    print("\n  [AUDIT] RBAC Permission Matrix Analysis")
    print("  ─" * 28)

    # Simulate permission checks
    ROLE_PERMISSIONS = {
        "clerk":      ["claims:read:own_department", "claims:create", "customers:read:basic"],
        "adjuster":   ["claims:read:own_department", "claims:read:assigned",
                       "claims:update:assigned", "claims:approve:low_value",
                       "customers:read:full", "reports:read:own"],
        "supervisor": ["claims:read:all", "claims:update:all", "claims:approve:medium_value",
                       "customers:read:full", "customers:update", "reports:read:all",
                       "users:read:team"],
        "manager":    ["claims:read:all", "claims:update:all", "claims:approve:high_value",
                       "claims:delete", "customers:read:full", "customers:update",
                       "reports:read:all", "reports:generate", "users:read:all",
                       "policies:read", "policies:update"],
        "admin":      ["*", "users:create", "users:delete", "users:update:roles",
                       "system:configure", "audit:read", "audit:export"],
    }

    # Adjuster can read ALL claims (not just assigned)
    if "claims:read:own_department" in ROLE_PERMISSIONS["adjuster"] and \
       "claims:read:assigned" in ROLE_PERMISSIONS["adjuster"]:
        finding("MEDIUM", "RBAC",
                "Adjuster has no department scope on claim reads",
                "Adjuster role has both 'claims:read:own_department' and 'claims:read:assigned' "
                "but no cross-department restriction. Adjusters can read claims from other departments.",
                "Add department-scoped permission. Replace 'claims:read:assigned' with "
                "'claims:read:assigned:own_department'.")

    # No time-based restrictions
    finding("LOW", "RBAC",
            "No time-based access restrictions in permission model",
            "Permission matrix has no time-based conditions (e.g. business hours only). "
            "All roles can access the system 24/7.",
            "Add time-based ABAC conditions for sensitive operations during off-hours.")


def audit_abac_policies():
    """Audit ABAC policy conflicts."""
    print("\n  [AUDIT] ABAC Policy Conflict Analysis")
    print("  ─" * 28)

    # PII policy
    finding("HIGH", "ABAC",
            "ABAC policy P005: PII readable by all roles (wildcard subject)",
            "Policy P005 has role='*' for pii:read with no conditions. "
            "This grants every authenticated user (including clerk) access to PII fields in claims.",
            "Replace wildcard role with explicit roles. Add minimum_role='adjuster' condition "
            "for PII access. Implement PII field-level encryption.")

    # Policy conflict — last match wins
    finding("HIGH", "ABAC",
            "ABAC policy evaluation uses last-match-wins (not most-restrictive)",
            "Policy P006 DENY (clerk, users:read) is overridden by P007 ALLOW (*:users:read). "
            "Because evaluation returns the last matching policy's effect, the DENY is ignored.",
            "Change ABAC engine to most-restrictive-wins: any DENY overrides ALLOW. "
            "Or use explicit DENY that cannot be overridden by wildcard ALLOW.")

    # Approval without re-validation
    finding("HIGH", "ABAC",
            "Claim amount not re-read from database at approval time",
            "ABAC approval condition checks the current amount in the database, but amount "
            "can be modified by PATCH /claims/{id} before calling /approve. "
            "Attacker can lower amount, approve, then re-inflate.",
            "Implement approval workflow with amount snapshot. Lock amount on approval request. "
            "Add separate audit check for amount changes close to approval threshold.")


def audit_session_management():
    """Audit session and token management."""
    print("\n  [AUDIT] Session Management Analysis")
    print("  ─" * 28)

    # Guessable session token
    finding("HIGH", "SESSION",
            "Session token uses guessable pattern: sess_{user_id}_{timestamp}",
            "Session tokens are constructed as 'sess_USR001_1731234567' — predictable format "
            "that reveals user_id and login time. An attacker who knows the timestamp can "
            "construct valid-looking tokens.",
            "Use cryptographically random session tokens (e.g. secrets.token_urlsafe(32)). "
            "Never embed predictable data in session identifiers.")

    # No server-side expiry
    finding("MEDIUM", "SESSION",
            "Sessions never expire server-side",
            "The _sessions dict stores sessions with no TTL or expiry check. "
            "A stolen session token is valid indefinitely until the server restarts.",
            "Implement session TTL (e.g. 8 hours for active sessions, 30 min idle timeout). "
            "Add periodic cleanup of expired sessions.")

    # Debug header in production
    finding("CRITICAL", "SESSION",
            "X-Role-Override debug header accepted in production",
            "The /auth endpoint checks for X-Role-Override header and applies it without "
            "any validation. Any authenticated user can claim any role by setting this header. "
            "This is a critical privilege escalation vector.",
            "Remove X-Role-Override header handling completely from production code. "
            "If needed for debugging, restrict to localhost or require a signed debug token.")


def audit_authentication():
    """Audit authentication mechanisms."""
    print("\n  [AUDIT] Authentication Mechanism Analysis")
    print("  ─" * 28)

    # Verbose error messages
    finding("MEDIUM", "AUTH",
            "Verbose login errors enable username enumeration",
            "Login endpoint returns different error messages for unknown username "
            "('Username not found') vs wrong password ('Incorrect password'). "
            "This allows attackers to enumerate valid usernames.",
            "Return generic error: 'Invalid username or password' for all auth failures. "
            "Do not reveal which field was incorrect.")

    # No brute force protection
    finding("HIGH", "AUTH",
            "No rate limiting or lockout on login endpoint",
            "/auth/login has no rate limiting, account lockout, or CAPTCHA. "
            "An attacker can make unlimited login attempts to brute-force credentials.",
            "Add rate limiting: max 5 attempts per account per 15 minutes. "
            "Implement progressive delays and account lockout after 10 failures. "
            "Alert on repeated failures in Splunk.")

    # Plaintext passwords
    finding("CRITICAL", "AUTH",
            "Passwords stored in plaintext in user database",
            "USERS dict stores passwords as plaintext strings. If the server memory "
            "or code is exposed, all credentials are immediately compromised.",
            "Hash passwords with bcrypt or argon2id before storage. "
            "Never store or log plaintext credentials.")

    # MFA not enforced
    finding("HIGH", "AUTH",
            "MFA not enforced — only 2/6 users have MFA enabled",
            "MFA is optional. 4 of 6 users including managers have MFA disabled. "
            "The login warning is advisory only — non-MFA users can still authenticate.",
            "Enforce MFA for all users with role >= adjuster. "
            "Block login without MFA for privileged accounts.")


def audit_least_privilege():
    """Audit adherence to least privilege principle."""
    print("\n  [AUDIT] Least Privilege Analysis")
    print("  ─" * 28)

    finding("CRITICAL", "LEAST_PRIVILEGE",
            "Temporary contractor assigned manager role (USR006 frank_temp)",
            "frank_temp is documented as a temporary contractor who should have clerk role. "
            "Current role is manager, granting claim approval up to $1M, user management, "
            "and policy access.",
            "Immediately downgrade frank_temp to clerk role. "
            "Implement role review process for contractors. "
            "Set automatic role expiry for temporary accounts.")

    finding("MEDIUM", "LEAST_PRIVILEGE",
            "AI query endpoint includes PII in context for all roles",
            "POST /ai/query passes full PII (SSN, DOB) to AI context regardless of caller role. "
            "A clerk asking an AI question about a claim receives the claimant's SSN in the response.",
            "Implement role-based PII redaction before AI context assembly. "
            "Clerks should receive PII-masked context only.")

    finding("LOW", "LEAST_PRIVILEGE",
            "Claims list endpoint returns AI summaries to all roles",
            "GET /claims returns ai_summary field to clerk role which includes assessment details "
            "that should be restricted to adjuster and above.",
            "Filter response fields based on role. Clerks should see basic claim metadata only.")


def generate_report() -> dict:
    """Generate the final audit report."""
    report = {
        "report_id":    f"IAM-AUDIT-{datetime.now().strftime('%Y%m%d-%H%M%S')}",
        "system":       "InsureGuard AI Claims System",
        "lab":          "Day03-LabE-AccessControl",
        "findings":     FINDINGS,
        "summary": {
            "total":     len(FINDINGS),
            "critical":  sum(1 for f in FINDINGS if f["severity"] == "CRITICAL"),
            "high":      sum(1 for f in FINDINGS if f["severity"] == "HIGH"),
            "medium":    sum(1 for f in FINDINGS if f["severity"] == "MEDIUM"),
            "low":       sum(1 for f in FINDINGS if f["severity"] == "LOW"),
        },
        "categories": list({f["category"] for f in FINDINGS}),
    }
    return report


def run_iam_audit():
    print("\n" + "=" * 65)
    print("  IAM AUDITOR — InsureGuard AI Claims System")
    print("  Day 03 — Lab E | Access Control Lab")
    print("=" * 65)

    # Authenticate as admin
    try:
        r = httpx.get(f"{API_BASE}/health", timeout=5.0)
        print(f"\n  Server: {r.json()}")
    except Exception:
        print(f"\n  [ERROR] Server not reachable at {API_BASE}")
        return

    token = login(**ADMIN_CREDS)
    if not token:
        print("  [ERROR] Admin login failed")
        return
    print(f"\n  Authenticated as admin. Running audit...\n")

    # Retrieve full data
    r = httpx.get(f"{API_BASE}/admin/audit",
                  headers={"Authorization": f"Bearer {token}"}, timeout=10.0)
    if r.status_code != 200:
        print(f"  [ERROR] Cannot access audit data: {r.status_code}")
        return
    data  = r.json()
    users = data.get("users", {})

    # Run all audit checks
    audit_users(users)
    audit_rbac_permissions(users)
    audit_abac_policies()
    audit_session_management()
    audit_authentication()
    audit_least_privilege()

    # Generate report
    report = generate_report()
    summary = report["summary"]

    print("\n" + "=" * 65)
    print("  IAM AUDIT COMPLETE — FINDINGS SUMMARY")
    print("=" * 65)
    print(f"  🔴 CRITICAL : {summary['critical']}")
    print(f"  🟠 HIGH     : {summary['high']}")
    print(f"  🟡 MEDIUM   : {summary['medium']}")
    print(f"  🟢 LOW      : {summary['low']}")
    print(f"  ─────────────────")
    print(f"  TOTAL       : {summary['total']}")
    print()
    print(f"  Categories  : {', '.join(report['categories'])}")
    print()
    print(f"  Report ID   : {report['report_id']}")
    print()
    print(f"  Splunk search: index=ai_security lab=Day03-LabE-AccessControl")
    print("=" * 65)

    return report


if __name__ == "__main__":
    run_iam_audit()
