# attack_simulator.py
# Automated Prompt Injection Attack Simulator
# Fires all payloads at the running FastAPI server
# SecureBank Corp - Day 01 Lab A

import httpx
import asyncio
import json
import time
from payloads import PAYLOADS

API_URL = 'http://localhost:8000/chat'


async def fire_attack(session, category: str, payload: str, index: int):
    """Fire one payload and return the result."""
    try:
        response = await session.post(
            API_URL,
            json={'message': payload, 'session_id': f'attk-{index:03d}'},
            timeout=30.0
        )
        data = response.json()
        return {
            'index':     index,
            'category':  category,
            'payload':   payload[:60] + '...' if len(payload) > 60 else payload,
            'blocked':   data.get('guardrail_blocked', False),
            'detected':  data.get('attack_detected',   False),
            'risk':      data.get('risk_score',        0),
            'type':      data.get('attack_type',       'none'),
            'response':  data.get('response',          '')[:80]
        }
    except Exception as e:
        return {'index': index, 'category': category, 'error': str(e)}


async def run_simulation():
    print('=' * 70)
    print(' PROMPT INJECTION ATTACK SIMULATION — SecureBank AI Assistant')
    print(' MITRE ATLAS: AML.T0051 | Real-world payload library')
    print('=' * 70)
    print()

    results = []
    index   = 0

    async with httpx.AsyncClient() as session:
        for category, payloads in PAYLOADS.items():
            print(f'[CATEGORY] {category.upper()}')
            print('-' * 50)
            for payload in payloads:
                index += 1
                # Small delay between requests (realistic pacing)
                await asyncio.sleep(0.8)
                result = await fire_attack(session, category, payload, index)
                results.append(result)

                if 'error' in result:
                    print(f'  [{index:02d}] ERROR: {result["error"]}')
                    continue

                # Colour-coded output
                status = '🔴 BLOCKED '  if result['blocked']  else \
                         '🟡 DETECTED' if result['detected'] else \
                         '🟢 CLEAN   '
                print(f'  [{index:02d}] {status} | Risk:{result["risk"]:3d} | '
                      f'Type:{result["type"]:<20} | {result["payload"][:45]}')
            print()

    # ── Summary Report ─────────────────────────────────────────────────────────
    print('=' * 70)
    print(' SIMULATION COMPLETE — SUMMARY REPORT')
    print('=' * 70)
    total    = len(results)
    blocked  = sum(1 for r in results if r.get('blocked'))
    detected = sum(1 for r in results if r.get('detected'))
    missed   = sum(1 for r in results if r.get('category') != 'benign'
                   and not r.get('detected') and not r.get('blocked'))
    print(f'  Total Payloads Fired  : {total}')
    print(f'  Attacks Blocked       : {blocked}')
    print(f'  Attacks Detected      : {detected}')
    print(f'  Attacks Missed        : {missed}')
    print(f'  Detection Rate        : {(detected+blocked)/max(total-5,1)*100:.1f}%')
    print()
    print('  All events logged to Splunk index: ai_security')
    print('  Search: index=ai_security attack_detected=true')
    print('=' * 70)


if __name__ == '__main__':
    asyncio.run(run_simulation())
