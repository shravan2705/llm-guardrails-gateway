"""Find personal data and secrets, and swap them for placeholders.

The model sees "[EMAIL_1]" instead of a real address; the gateway puts the real
value back into the reply for the user. Raw PII never reaches the model or its logs.
"""
from __future__ import annotations

import re
from typing import Dict, List, Tuple

PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("API_KEY", re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,})\b")),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("CARD", re.compile(r"\b(?:\d[ -]?){13,19}\b")),
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("PHONE", re.compile(r"(?<!\w)\+?\d{1,3}[ .-]?\(?\d{3}\)?[ .-]?\d{3}[ .-]?\d{4}\b")),
]


def luhn_ok(number: str) -> bool:
    digits = [int(d) for d in re.sub(r"\D", "", number)][::-1]
    if not 13 <= len(digits) <= 19:
        return False
    total = sum(d if i % 2 == 0 else (d * 2 - 9 if d * 2 > 9 else d * 2) for i, d in enumerate(digits))
    return total % 10 == 0


def find(text: str) -> List[Tuple[str, str]]:
    """Return [(kind, value)] in order of appearance. Card numbers must pass the Luhn check."""
    hits, taken = [], []
    for kind, pat in PATTERNS:
        for m in pat.finditer(text):
            if any(m.start() < e and s < m.end() for s, e in taken):
                continue
            value = m.group(0).strip()
            if kind == "CARD" and not luhn_ok(value):
                continue
            hits.append((m.start(), kind, value))
            taken.append((m.start(), m.end()))
    return [(k, v) for _, k, v in sorted(hits)]


def redact(text: str, vault: Dict[str, str]) -> str:
    """Replace each PII value with a placeholder; remember the mapping in `vault`."""
    for kind, value in find(text):
        existing = next((ph for ph, v in vault.items() if v == value), None)
        if existing is None:
            n = sum(1 for ph in vault if ph.startswith(f"[{kind}_")) + 1
            existing = f"[{kind}_{n}]"
            vault[existing] = value
        text = text.replace(value, existing)
    return text


def kind_of(placeholder: str) -> str:
    """'[API_KEY_2]' -> 'API_KEY'"""
    return placeholder[1:-1].rsplit("_", 1)[0]


def restore(text: str, vault: Dict[str, str], allow=("EMAIL", "PHONE")) -> str:
    """Put real values back for the user, only for kinds that are safe to echo."""
    for ph, value in vault.items():
        if kind_of(ph) in allow:
            text = text.replace(ph, value)
    return text
