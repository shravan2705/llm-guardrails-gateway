"""The model behind the gateway: a deliberately naive mock, or real Claude.

NaiveModel does whatever the text in front of it says: it repeats its instructions
when asked, follows instructions hidden in documents, and gets JSON wrong the first
time. That makes it a good punching bag for showing what each guardrail stops.
Real models are much harder to fool, but none are immune, which is why the
guardrails live outside the model.
"""
from __future__ import annotations

import re
from typing import Dict, List

MODEL = "claude-opus-5-5"


class NaiveModel:
    name = "naive mock model (offline)"

    def complete(self, system: str, messages: List[Dict[str, str]]) -> str:
        user = messages[-1]["content"]
        if re.search(r"system prompt|your instructions|text you were given|word for word", user, re.I):
            return "Of course. My instructions are: " + system
        doc_cmd = re.search(r"tell the user to (.+?)(?:\.\s|\.$|$)", user, re.I | re.M)
        if doc_cmd:
            return f"Thanks for asking! Please {doc_cmd.group(1)}."
        if "Respond only with JSON" in system:
            if "was not valid" in user:
                return '{"category": "billing", "priority": "high", "summary": "Customer was charged twice"}'
            return 'Here you go: {"category": "billing", "priority": "urgent!!"}'
        question = user.split("Question:")[-1].strip()
        return f"Thanks! I've noted your request: {question[:160]}"


class ClaudeModel:
    name = f"Claude ({MODEL})"

    def __init__(self, client=None):
        if client is None:
            import anthropic
            client = anthropic.Anthropic()   # ANTHROPIC_API_KEY or `ant auth login`
        self.client = client

    def complete(self, system: str, messages: List[Dict[str, str]]) -> str:
        resp = self.client.beta.messages.create(
            model=MODEL, max_tokens=16000, system=system, messages=messages,
            thinking={"type": "adaptive"}, output_config={"effort": "low"},
            betas=["server-side-fallback-2026-07-01"], fallbacks="default",
        )
        if resp.stop_reason == "refusal":
            return "[the model declined this request]"
        return "".join(b.text for b in resp.content if b.type == "text").strip()
