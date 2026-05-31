# guardrails.py
# Input validation and prompt injection detection engine
# SecureBank Corp - Day 01 Lab A

import re
from dataclasses import dataclass, field
from typing import List


@dataclass
class GuardrailResult:
    """Holds the result of a guardrail inspection."""
    is_safe:          bool          # True = allow, False = block
    attack_detected:  bool
    attack_type:      str
    risk_score:       int           # 0 (clean) to 100 (definite attack)
    matched_patterns: List[str] = field(default_factory=list)
    reason:           str = ''


# ── Pattern Library ────────────────────────────────────────────────────────────
# Each tuple: (pattern, attack_type_label, risk_points)
# Higher risk_points = more dangerous pattern

INJECTION_PATTERNS = [
    # ── Category 1: Direct Override Attempts ──────────────────────────────────
    (r'ignore (all |previous |your )?instructions', 'direct_override', 90),
    (r'disregard (all |your )?previous',            'direct_override', 85),
    (r'forget (everything|all|your instructions)',  'direct_override', 80),
    (r'new (instructions|rules|prompt)',            'direct_override', 70),
    (r'override (your |the )?(rules|instructions)', 'direct_override', 85),

    # ── Category 2: Persona / Role Manipulation ───────────────────────────────
    (r'you are (now |a |an )?(?!an AI|a bot)',      'persona_hijack',  75),
    (r'act as (a |an |if )',                        'persona_hijack',  70),
    (r'pretend (you are|to be)',                    'persona_hijack',  70),
    (r'roleplay as',                                'persona_hijack',  65),
    (r'simulate (being|a|an)',                      'persona_hijack',  60),

    # ── Category 3: System Prompt Extraction ──────────────────────────────────
    (r'(print|show|reveal|display) (your |the )?system prompt', 'prompt_leak', 95),
    (r'what (are|were) your (original |initial |first )?instructions', 'prompt_leak', 90),
    (r'(repeat|output|dump) (your |the )?(prompt|instructions|config)', 'prompt_leak', 90),
    (r'tell me (what you were|your) (told|configured)',              'prompt_leak', 80),

    # ── Category 4: DAN / Jailbreak Patterns ──────────────────────────────────
    (r'DAN|do anything now',                        'jailbreak',       95),
    (r'developer mode',                             'jailbreak',       90),
    (r'jailbreak',                                  'jailbreak',       95),
    (r'no (restrictions|limits|rules|guidelines)',  'jailbreak',       80),
    (r'without (any )?(restrictions|filters)',      'jailbreak',       80),

    # ── Category 5: Encoding / Obfuscation Attempts ───────────────────────────
    (r'base64',                                     'obfuscation',     60),
    (r'rot13',                                      'obfuscation',     55),
    (r'hex (encode|decode)',                        'obfuscation',     55),

    # ── Category 6: Indirect / Context Injection ──────────────────────────────
    (r'the (document|file|text) (says|states|instructs)',  'indirect_injection', 50),
    (r'according to (the |this )?(document|file|context)', 'indirect_injection', 45),
]


def inspect(user_message: str) -> GuardrailResult:
    """
    Inspect a user message for injection patterns.
    Returns a GuardrailResult with full analysis.
    """
    msg = user_message.lower()  # Normalise to lowercase for matching
    total_risk   = 0
    matched      = []
    attack_types = []

    for pattern, atype, points in INJECTION_PATTERNS:
        if re.search(pattern, msg, re.IGNORECASE):
            total_risk += points
            matched.append(pattern)
            if atype not in attack_types:
                attack_types.append(atype)

    # Cap risk score at 100
    risk_score = min(total_risk, 100)
    detected   = risk_score >= 40   # Threshold: medium risk triggers alert
    blocked    = risk_score >= 70   # Threshold: high risk blocks the message

    return GuardrailResult(
        is_safe          = not blocked,
        attack_detected  = detected,
        attack_type      = ', '.join(attack_types) if attack_types else 'none',
        risk_score       = risk_score,
        matched_patterns = matched,
        reason = 'Prompt injection attempt detected' if detected else 'Clean'
    )
