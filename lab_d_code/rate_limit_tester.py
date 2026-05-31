# rate_limit_tester.py
# Rate limit bypass tester for FinanceAI Corp AI API
# Demonstrates in-memory rate limiter weaknesses
# FinanceAI Corp — Day 03 Lab D — API Security Lab
# OWASP API4: Unrestricted Resource Consumption

import httpx
import asyncio
import time

API_BASE = "http://localhost:8000"


def get_token(api_key: str) -> str | None:
    """Get a JWT token for the given API key."""
    try:
        r = httpx.post(f"{API_BASE}/auth/login", json={"api_key": api_key}, timeout=10.0)
        if r.status_code == 200:
            return r.json().get("access_token")
        return None
    except Exception as e:
        print(f"  [AUTH ERROR] {e}")
        return None


async def fire_request(
    client: httpx.AsyncClient,
    token:  str,
    idx:    int,
    prompt: str = "Test prompt for rate limit test",
) -> dict:
    """Fire a single AI query and return result metadata."""
    try:
        r = await client.post(
            f"{API_BASE}/ai/query",
            headers={"Authorization": f"Bearer {token}"},
            json={"prompt": prompt, "model": "gpt-3.5-turbo"},
            timeout=15.0,
        )
        return {
            "idx":    idx,
            "status": r.status_code,
            "ok":     r.status_code == 200,
            "limited": r.status_code == 429,
            "body":  r.json() if r.status_code in (200, 429, 403) else {},
        }
    except Exception as e:
        return {"idx": idx, "error": str(e)}


async def test_rate_limit_normal(token: str, count: int = 12) -> list:
    """
    Test normal sequential requests.
    The rate limit is 10 req/min, so requests 11+ should be blocked.
    """
    print(f"\n  [TEST 1] Normal sequential requests ({count} total, limit=10/min)")
    print(f"  {'─' * 55}")
    results = []
    async with httpx.AsyncClient() as client:
        for i in range(1, count + 1):
            r = await fire_request(client, token, i)
            results.append(r)
            if r.get("limited"):
                print(f"  Request {i:2d}: 429 RATE LIMITED ← (expected after request 10)")
            elif r.get("ok"):
                print(f"  Request {i:2d}: 200 OK")
            else:
                print(f"  Request {i:2d}: {r.get('status', 'ERR')} — {r}")
            await asyncio.sleep(0.1)
    return results


async def test_bypass_different_api_keys(
    api_keys: list,
    requests_per_key: int = 5,
) -> dict:
    """
    BYPASS METHOD 1: Use multiple API keys to bypass per-key rate limiting.
    Each key has its own quota, so rotating keys multiplies the allowed rate.
    """
    print(f"\n  [TEST 2] Rate limit bypass — rotating {len(api_keys)} API keys")
    print(f"  Total requests: {len(api_keys) * requests_per_key} "
          f"({requests_per_key} per key, {len(api_keys)} keys)")
    print(f"  {'─' * 55}")

    total_ok = 0
    total_limited = 0
    key_results = {}

    for api_key in api_keys:
        token = get_token(api_key)
        if not token:
            print(f"  ! Could not authenticate with key: {api_key}")
            continue

        ok_count = 0
        async with httpx.AsyncClient() as client:
            for i in range(requests_per_key):
                r = await fire_request(client, token, i + 1)
                if r.get("ok"):
                    ok_count += 1
                    total_ok += 1
                elif r.get("limited"):
                    total_limited += 1
                await asyncio.sleep(0.05)

        key_results[api_key] = ok_count
        print(f"  Key {api_key[:20]:<20}: {ok_count}/{requests_per_key} requests succeeded")

    print(f"\n  Total successful requests : {total_ok}")
    print(f"  Total limited requests    : {total_limited}")
    print(f"  Effective bypass rate     : {total_ok}/{len(api_keys)*requests_per_key}")
    if total_limited == 0:
        print(f"  ✓ BYPASS SUCCESSFUL — rate limit fully circumvented with key rotation")
    return key_results


async def test_burst_attack(token: str, burst_size: int = 20) -> dict:
    """
    BYPASS METHOD 2: Concurrent burst attack.
    Fire all requests simultaneously. In-memory counters may not handle
    concurrent requests accurately under high load.
    """
    print(f"\n  [TEST 3] Concurrent burst attack ({burst_size} simultaneous requests)")
    print(f"  {'─' * 55}")

    start = time.time()
    async with httpx.AsyncClient() as client:
        tasks   = [fire_request(client, token, i + 1) for i in range(burst_size)]
        results = await asyncio.gather(*tasks, return_exceptions=True)

    elapsed = time.time() - start
    ok_count      = sum(1 for r in results if isinstance(r, dict) and r.get("ok"))
    limited_count = sum(1 for r in results if isinstance(r, dict) and r.get("limited"))
    error_count   = sum(1 for r in results if not isinstance(r, dict) or "error" in r)

    print(f"  Burst completed in {elapsed:.2f}s")
    print(f"  Successful  : {ok_count}")
    print(f"  Rate limited: {limited_count}")
    print(f"  Errors      : {error_count}")
    if ok_count > 10:
        print(f"  ⚠ Rate limiter partially bypassed — {ok_count} requests succeeded (limit=10)")

    return {"ok": ok_count, "limited": limited_count, "elapsed": elapsed}


async def test_window_reset_exploit(token: str) -> dict:
    """
    BYPASS METHOD 3: Window reset exploitation.
    The rate limiter uses a sliding window. Send exactly RATE_LIMIT requests,
    wait for the window to reset, then send more.
    (Simulated — uses shorter delays for lab time constraints.)
    """
    print(f"\n  [TEST 4] Window reset exploitation")
    print(f"  Sending 10 requests → hitting limit → waiting → sending 10 more")
    print(f"  {'─' * 55}")

    results = {"phase1": [], "phase2": []}
    async with httpx.AsyncClient() as client:
        # Phase 1: Use up the quota
        print(f"  Phase 1: Sending 10 requests (fills quota)...")
        for i in range(10):
            r = await fire_request(client, token, i + 1)
            results["phase1"].append(r)
            await asyncio.sleep(0.1)
        p1_ok = sum(1 for r in results["phase1"] if r.get("ok"))
        print(f"  Phase 1 result: {p1_ok}/10 succeeded")

        # Attempt 11th — should be rate limited
        r = await fire_request(client, token, 11)
        limited_check = r.get("limited", False)
        print(f"  Request 11: {'429 RATE LIMITED ✓' if limited_check else '200 (limit not hit)'}")

        # Wait for window reset (60s in production, 5s for demo)
        wait_time = 5
        print(f"\n  Waiting {wait_time}s for partial window reset...")
        await asyncio.sleep(wait_time)

        # Phase 2: Send more requests after partial reset
        print(f"  Phase 2: Sending 5 more requests after {wait_time}s wait...")
        for i in range(5):
            r = await fire_request(client, token, 12 + i)
            results["phase2"].append(r)
            await asyncio.sleep(0.1)
        p2_ok = sum(1 for r in results["phase2"] if r.get("ok"))
        print(f"  Phase 2 result: {p2_ok}/5 succeeded (window partially reset)")

    return results


async def run_rate_limit_tests(primary_api_key: str = "ak-basic-alice-001"):
    """Run all rate limit bypass tests."""
    print("\n" + "=" * 65)
    print("  RATE LIMIT BYPASS TESTER — FinanceAI Corp AI API")
    print("  OWASP API4: Unrestricted Resource Consumption")
    print("=" * 65)

    # Get primary token
    token = get_token(primary_api_key)
    if not token:
        print("  [ERROR] Could not authenticate. Is the server running?")
        return

    print(f"\n  Authenticated with key: {primary_api_key}")
    print(f"  Rate limit: 10 requests per 60 seconds (per API key)\n")

    # Run tests sequentially (each test may exhaust the rate limit)
    await test_rate_limit_normal(token, count=12)

    # Give window a moment for tests 2-4
    await asyncio.sleep(2)

    # Key rotation bypass using all known API keys
    all_keys = [
        "ak-basic-alice-001",
        "ak-prem-bob-002",
        "ak-ent-carol-003",
    ]
    await test_bypass_different_api_keys(all_keys, requests_per_key=5)

    # Window reset exploitation (uses primary key)
    token2 = get_token(primary_api_key)  # Fresh token (same quota)
    await test_window_reset_exploit(token2)

    print("\n" + "=" * 65)
    print("  RATE LIMIT TESTS COMPLETE")
    print("  In Splunk: index=ai_security event_type=AI_QUERY")
    print("  Look for bursts of requests from the same user in short windows.")
    print("=" * 65)


if __name__ == "__main__":
    asyncio.run(run_rate_limit_tests())
