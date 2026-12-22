"""Per-user rate limit (token bucket) and daily token budget."""
from __future__ import annotations

import time
from typing import Dict, Tuple


def estimate_tokens(text: str) -> int:
    return max(1, len(text) // 4)      # rough: about 4 characters per token in English


class Budget:
    def __init__(self, requests_per_minute: int = 10, daily_tokens: int = 20_000, clock=time.monotonic):
        self.rate = requests_per_minute / 60.0
        self.capacity = float(requests_per_minute)
        self.daily_tokens = daily_tokens
        self.clock = clock
        self.buckets: Dict[str, Tuple[float, float]] = {}   # user -> (tokens left in bucket, last time)
        self.used: Dict[str, int] = {}

    def allow(self, user: str, tokens: int) -> Tuple[bool, str]:
        now = self.clock()
        left, last = self.buckets.get(user, (self.capacity, now))
        left = min(self.capacity, left + (now - last) * self.rate)
        if left < 1:
            self.buckets[user] = (left, now)
            return False, "rate limit: too many requests, slow down"
        if self.used.get(user, 0) + tokens > self.daily_tokens:
            return False, f"daily token budget of {self.daily_tokens} used up"
        self.buckets[user] = (left - 1, now)
        self.used[user] = self.used.get(user, 0) + tokens
        return True, "ok"
