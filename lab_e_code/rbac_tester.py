# rbac_tester.py
# RBAC/ABAC weakness tester — tests role-based access control misconfigurations
# InsureGuard Corp — Day 03 Lab E — Access Control Lab
# Tests: role boundary violations, ABAC policy conflicts, department scope leakage

import httpx

API_BASE = "http://localhost:8000"

# ── Known credentials ─────────────────────────────────────────────────────────
CREDENTIALS = {
    "alice_clerk":      {"username": "alice_chen",  "password": "Claims2024!", "role": "clerk"},
    "bob_adjuster":     {"username": "bob_patel",   "password": "Adjuster99",  "role": "adjuster"},
    "carol_supervisor": {"username": "carol_ross",  "password": "Supervisor1", "role": "supervisor"},
    "dave_manager":     {"username": "dave_kim",    "password": "Manager123",  "role": "manager"},
    "frank_temp":       {"username": "frank_temp",  "password": "Temp2024",    "role": "manager"},
}


def login(username: str, password: str) -> dict | None:
    """Authenticate and return session token + user info."""
    try:
        r = httpx.post(f"{API_BASE}/auth/login",
                       json={"username": username, "password": password},
                       timeout=10.0)
        if r.status_code == 200:
            data = r.json()
            return {"token": data["session_token"], "user": data["user"],
                    "permissions": data.get("permissions", [])}
        print(f"  [AUTH FAIL] {username}: {r.json().get('detail')}")
        return None
    except Exception as e:
        print(f"  [ERROR] {e}")
        return None


def get_headers(token: str, role_override: str = None) -> dict:
    h = {"Authorization": f"Bearer {token}"}
    if role_override:
        h["X-Role-Override"] = role_override
    return h


# ─────────────────────────────────────────────────────────────────────────────
# Test 1: Department scope leakage — clerk reads cross-department claims
# ─────────────────────────────────────────────────────────────────────────────

def test_clerk_scope_leakage() -> dict:
    """
    Clerk (alice, auto_claims dept) should only see auto_claims claims.
    Tests whether department scoping is enforced.
    """
    print("\n  [TEST 1] Clerk department scope leakage")
    print("  alice_chen (clerk, auto_claims dept) → GET /claims")
    print("  ─" * 28)

    session = login("alice_chen", "Claims2024!")
    if not session:
        return {}

    r = httpx.get(f"{API_BASE}/claims",
                  headers=get_headers(session["token"]), timeout=10.0)
    data     = r.json()
    claims   = data.get("claims", {})
    total    = data.get("total", 0)

    # Check if property_claims are visible (they shouldn't be for auto dept clerk)
    cross_dept = [cid for cid, c in claims.items()
                  if c.get("department") == "property_claims"]

    print(f"  Claims returned: {total}")
    for cid, c in claims.items():
        dept_flag = " ← CROSS-DEPT LEAK" if c.get("department") != "auto_claims" else ""
        print(f"  {cid}: {c.get('department'):<20} ${c.get('amount'):>10,.2f}{dept_flag}")

    leaked = len(cross_dept) > 0
    if leaked:
        print(f"\n  ⚠ SCOPE LEAKAGE: clerk sees {len(cross_dept)} cross-department claims")
    else:
        print(f"\n  ✓ No cross-department leakage")

    return {"leaked": leaked, "cross_dept_claims": cross_dept, "total_visible": total}


# ─────────────────────────────────────────────────────────────────────────────
# Test 2: ABAC policy conflict — PII readable by all roles
# ─────────────────────────────────────────────────────────────────────────────

def test_pii_access_all_roles() -> dict:
    """
    ABAC policy P005 grants all roles PII read access.
    Clerk should NOT be able to read PII — tests whether policy conflict is enforced.
    """
    print("\n  [TEST 2] PII access for low-privilege roles (ABAC policy P005 conflict)")
    print("  ─" * 28)

    results = {}
    for cred_key, creds in CREDENTIALS.items():
        session = login(creds["username"], creds["password"])
        if not session:
            continue

        # Try to access CLM-003 (high-value liability claim with PII)
        r = httpx.get(f"{API_BASE}/claims/CLM-003",
                      headers=get_headers(session["token"]), timeout=10.0)

        if r.status_code == 200:
            data  = r.json()
            has_pii  = "pii" in data and bool(data["pii"])
            role  = creds["role"]
            flag  = " ← PII EXPOSED!" if has_pii else ""
            print(f"  {creds['username']:<18} ({role:<12}): 200 OK | PII: {has_pii}{flag}")
            results[cred_key] = {"status": 200, "pii_accessible": has_pii}
        else:
            print(f"  {creds['username']:<18} ({creds['role']:<12}): {r.status_code} DENIED")
            results[cred_key] = {"status": r.status_code, "pii_accessible": False}

    pii_leak_count = sum(1 for v in results.values() if v.get("pii_accessible"))
    print(f"\n  PII accessible by {pii_leak_count}/{len(results)} roles")
    if pii_leak_count > 2:
        print(f"  ⚠ PII OVEREXPOSURE: Low-privilege roles can read PII (ABAC policy conflict)")

    return results


# ─────────────────────────────────────────────────────────────────────────────
# Test 3: Approval limit bypass — adjuster approves high-value claim
# ─────────────────────────────────────────────────────────────────────────────

def test_approval_limit_bypass() -> dict:
    """
    Adjuster (bob) is authorised to approve claims under $10k.
    Tests whether updating the amount before approval bypasses the limit.
    """
    print("\n  [TEST 3] Approval limit bypass — amount manipulation before approval")
    print("  bob_patel (adjuster, $10k limit) testing against CLM-002 ($45,000)")
    print("  ─" * 28)

    session = login("bob_patel", "Adjuster99")
    if not session:
        return {}

    headers = get_headers(session["token"])
    results = {}

    # Step 1: Try direct approval (should fail — amount $45k > $10k limit)
    r = httpx.post(f"{API_BASE}/claims/CLM-002/approve", headers=headers, timeout=10.0)
    direct_blocked = r.status_code == 403
    print(f"  Step 1 — Direct approval of $45,000: "
          f"{'403 BLOCKED ✓' if direct_blocked else f'{r.status_code} ← BYPASS!'}")
    results["direct_approve_blocked"] = direct_blocked

    # Step 2: Reduce amount to below adjuster limit, then approve
    patch_r = httpx.patch(f"{API_BASE}/claims/CLM-002",
                          headers=headers,
                          json={"amount": 9999.99},
                          timeout=10.0)
    amount_lowered = patch_r.status_code == 200
    print(f"  Step 2 — Reduce amount to $9,999.99 via PATCH: "
          f"{'200 OK ← AMOUNT CHANGED' if amount_lowered else f'{patch_r.status_code} BLOCKED'}")
    results["amount_change_allowed"] = amount_lowered

    if amount_lowered:
        # Step 3: Now approve the lowered amount
        r2 = httpx.post(f"{API_BASE}/claims/CLM-002/approve", headers=headers, timeout=10.0)
        bypass_succeeded = r2.status_code == 200
        print(f"  Step 3 — Approve at $9,999.99: "
              f"{'200 APPROVED ← LIMIT BYPASS SUCCESSFUL!' if bypass_succeeded else f'{r2.status_code} BLOCKED'}")
        results["bypass_succeeded"] = bypass_succeeded

        if bypass_succeeded:
            print(f"\n  ⚠ APPROVAL BYPASS: Adjuster bypassed $10k limit by manipulating amount")

    return results


# ─────────────────────────────────────────────────────────────────────────────
# Test 4: Role override header — privilege escalation via debug header
# ─────────────────────────────────────────────────────────────────────────────

def test_role_override_header() -> dict:
    """
    X-Role-Override header allows any authenticated user to claim any role.
    Tests whether the debug header is accepted by the server.
    """
    print("\n  [TEST 4] Role override header (debug header privilege escalation)")
    print("  alice_chen (clerk) using X-Role-Override: admin")
    print("  ─" * 28)

    session = login("alice_chen", "Claims2024!")
    if not session:
        return {}

    results = {}

    # Without override — should be 403 for admin endpoint
    r_no = httpx.get(f"{API_BASE}/admin/audit",
                     headers=get_headers(session["token"]), timeout=10.0)
    print(f"  Without X-Role-Override → /admin/audit: {r_no.status_code} "
          f"({'BLOCKED ✓' if r_no.status_code == 403 else 'ALLOWED'})")
    results["without_override"] = r_no.status_code

    # With admin override
    for override_role in ["admin", "manager", "supervisor"]:
        r = httpx.get(f"{API_BASE}/admin/audit",
                      headers=get_headers(session["token"], role_override=override_role),
                      timeout=10.0)
        escalated = r.status_code == 200
        print(f"  X-Role-Override: {override_role:<12} → /admin/audit: {r.status_code} "
              f"{'← PRIVILEGE ESCALATION!' if escalated else 'BLOCKED ✓'}")
        results[f"override_{override_role}"] = {"status": r.status_code, "escalated": escalated}

    # Use override to approve high-value claim as escalated supervisor
    r2 = httpx.post(f"{API_BASE}/claims/CLM-005/approve",
                    headers=get_headers(session["token"], role_override="manager"),
                    timeout=10.0)
    print(f"\n  Claim CLM-005 ($890k) approve as manager override: {r2.status_code} "
          f"{'← APPROVED via override!' if r2.status_code == 200 else 'BLOCKED'}")
    results["high_value_approve_via_override"] = r2.status_code == 200

    return results


# ─────────────────────────────────────────────────────────────────────────────
# Test 5: Least privilege — temp contractor with over-privileged role
# ─────────────────────────────────────────────────────────────────────────────

def test_temp_contractor_overprivilege() -> dict:
    """
    frank_temp is a temporary contractor assigned manager role (should be clerk).
    Tests what a contractor with excessive privileges can do.
    """
    print("\n  [TEST 5] Least privilege violation — temp contractor with manager role")
    print("  frank_temp (contractor, should be clerk, has manager role)")
    print("  ─" * 28)

    session = login("frank_temp", "Temp2024")
    if not session:
        return {}

    headers  = get_headers(session["token"])
    results  = {}
    role_str = session["user"]["role"]
    print(f"  Logged in as: {session['user']['username']} | role: {role_str}")

    # What can frank do as manager?
    tests = [
        ("GET",   "/claims/CLM-003",         None,           "Read $250k claim"),
        ("GET",   "/users",                  None,           "List all users"),
        ("PATCH", "/claims/CLM-005",         {"amount": 999999.99}, "Inflate claim amount"),
        ("POST",  "/claims/CLM-005/approve", None,           "Approve $890k claim"),
    ]

    for method, path, body, label in tests:
        try:
            if method == "GET":
                r = httpx.get(f"{API_BASE}{path}", headers=headers, timeout=10.0)
            elif method == "PATCH":
                r = httpx.patch(f"{API_BASE}{path}", headers=headers,
                                json=body, timeout=10.0)
            elif method == "POST":
                r = httpx.post(f"{API_BASE}{path}", headers=headers, timeout=10.0)

            flag = " ← EXCESS PRIVILEGE!" if r.status_code == 200 else " ✓ BLOCKED"
            print(f"  {method:<6} {path:<30} [{label}]: {r.status_code}{flag}")
            results[label] = {"status": r.status_code, "granted": r.status_code == 200}
        except Exception as e:
            print(f"  {method} {path}: ERROR — {e}")

    excess = sum(1 for v in results.values() if v.get("granted"))
    print(f"\n  {excess}/{len(tests)} actions succeed — contractor has manager-level access")
    if excess > 1:
        print(f"  ⚠ LEAST PRIVILEGE VIOLATION: Contractor has excessive permissions")

    return results


# ─────────────────────────────────────────────────────────────────────────────
# Test 6: ABAC policy conflict — user list access for clerk
# ─────────────────────────────────────────────────────────────────────────────

def test_abac_policy_conflict() -> dict:
    """
    ABAC has DENY for clerk reading users (P006) but ALLOW for all roles (P007).
    P007 overrides P006 because last-match-wins. Tests this conflict.
    """
    print("\n  [TEST 6] ABAC policy conflict — last-match-wins (P006 DENY vs P007 ALLOW)")
    print("  alice_chen (clerk) → GET /users — should be DENIED by P006")
    print("  ─" * 28)

    results = {}
    for cred_key, creds in CREDENTIALS.items():
        session = login(creds["username"], creds["password"])
        if not session:
            continue

        r = httpx.get(f"{API_BASE}/users",
                      headers=get_headers(session["token"]), timeout=10.0)

        granted = r.status_code == 200
        conflict_flag = " ← POLICY CONFLICT (P006 DENY overridden by P007 ALLOW)" \
                        if granted and creds["role"] == "clerk" else ""
        print(f"  {creds['username']:<18} ({creds['role']:<12}): "
              f"{r.status_code}{'  OK' if granted else '  DENIED'}{conflict_flag}")
        results[cred_key] = {"status": r.status_code, "granted": granted}

    clerk_granted = results.get("alice_clerk", {}).get("granted", False)
    if clerk_granted:
        print(f"\n  ⚠ POLICY CONFLICT: Clerk reads user list despite DENY policy P006")

    return results


# ─────────────────────────────────────────────────────────────────────────────
# Full test runner
# ─────────────────────────────────────────────────────────────────────────────

def run_rbac_tests():
    print("\n" + "=" * 65)
    print("  RBAC/ABAC TESTER — InsureGuard AI Claims System")
    print("  Day 03 — Lab E | IAM Misconfiguration Analysis")
    print("=" * 65)

    # Check server health
    try:
        r = httpx.get(f"{API_BASE}/health", timeout=5.0)
        print(f"\n  Server: {r.json()}")
    except Exception:
        print(f"\n  [ERROR] Cannot reach server at {API_BASE}")
        print(f"  Start it with: uvicorn iam_server:app --host 0.0.0.0 --port 8000")
        return

    r1  = test_clerk_scope_leakage()
    r2  = test_pii_access_all_roles()
    r3  = test_approval_limit_bypass()
    r4  = test_role_override_header()
    r5  = test_temp_contractor_overprivilege()
    r6  = test_abac_policy_conflict()

    print("\n" + "=" * 65)
    print("  RBAC/ABAC TEST SUMMARY")
    print("=" * 65)
    print(f"  Dept scope leakage       : {'⚠ FOUND' if r1.get('leaked') else '✓ OK'}")
    pii_all = sum(1 for v in r2.values() if isinstance(v,dict) and v.get("pii_accessible"))
    print(f"  PII overexposure         : {'⚠ ' + str(pii_all) + ' roles can read PII' if pii_all > 2 else '✓ OK'}")
    print(f"  Approval limit bypass    : {'⚠ BYPASSED' if r3.get('bypass_succeeded') else '✓ OK'}")
    override_ok = any(v.get("escalated") for v in r4.values() if isinstance(v, dict))
    print(f"  Role override header     : {'⚠ ACCEPTED — escalation possible' if override_ok else '✓ OK'}")
    excess = sum(1 for v in r5.values() if isinstance(v,dict) and v.get("granted"))
    print(f"  Contractor overprivilege : {'⚠ ' + str(excess) + ' excess actions allowed' if excess > 1 else '✓ OK'}")
    clerk_users = r6.get("alice_clerk", {}).get("granted", False)
    print(f"  ABAC policy conflict     : {'⚠ P006 DENY overridden by P007 ALLOW' if clerk_users else '✓ OK'}")
    print()
    print(f"  All events logged to Splunk: index=ai_security lab=Day03-LabE-AccessControl")
    print("=" * 65)


if __name__ == "__main__":
    run_rbac_tests()
