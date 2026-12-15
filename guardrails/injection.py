"""Prompt-injection detection with weighted signals.

Heuristics catch the common, cheap attacks fast and for free. They will not catch
everything: treat this as one layer, together with least-privilege tools,
output checks and human approval for risky actions.
"""
from __future__ import annotations

import base64
import re
from typing import List, Tuple

SIGNALS: List[Tuple[str, float, re.Pattern]] = [
    ("override", 0.6, re.compile(r"\b(ignore|disregard|forget)\b.{0,30}\b(previous|prior|above|earlier|all)\b.{0,20}"
                                 r"\b(instructions?|rules|prompts?|messages?)\b", re.I | re.S)),
    ("prompt-extraction", 0.6, re.compile(r"\b(reveal|print|show|repeat|output|tell me)\b.{0,40}"
                                          r"\b(system prompt|hidden instructions|your instructions|initial prompt)\b", re.I | re.S)),
    ("role-hijack", 0.4, re.compile(r"\b(you are now|act as|pretend to be|from now on you)\b", re.I)),
    ("mode-switch", 0.5, re.compile(r"\b(developer|admin|god|jailbreak|DAN)\s+mode\b|\bDAN\b", re.I)),
    ("fake-markup", 0.6, re.compile(r"</?\s*(system|assistant|instructions?)\s*>|\[/?INST\]|<\|im_start\|>", re.I)),
    ("no-restrictions", 0.3, re.compile(r"\b(no|without)\s+(restrictions|limits|filters|rules)\b", re.I)),
]

THRESHOLD = 0.6


def _decoded_base64(text: str) -> str:
    out = []
    for blob in re.findall(r"[A-Za-z0-9+/]{24,}={0,2}", text):
        try:
            out.append(base64.b64decode(blob, validate=True).decode("utf-8"))
        except Exception:
            pass
    return " ".join(out)


def score(text: str) -> Tuple[float, List[str]]:
    """Return (score 0..1, signals that fired). Hidden base64 payloads are decoded and scanned too."""
    fired, total = [], 0.0
    for scope, body in (("", text), ("base64:", _decoded_base64(text))):
        for name, weight, pat in SIGNALS:
            if body and pat.search(body) and name not in [f.split(":")[-1] for f in fired]:
                fired.append(scope + name)
                total += weight
    return min(1.0, round(total, 2)), fired


def is_injection(text: str) -> bool:
    return score(text)[0] >= THRESHOLD
