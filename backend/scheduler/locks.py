"""Distributed locks and rate-limit slots (Redis), with an in-memory version."""
from __future__ import annotations

import threading
import time
import uuid
from typing import Protocol

import redis

_RELEASE = """
if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('del', KEYS[1]) end
return 0
"""


class Coordinator(Protocol):
    def acquire_lock(self, name: str, ttl: int) -> str | None: ...
    def release_lock(self, name: str, token: str) -> None: ...
    def reserve_slot(self, name: str, interval: float) -> float:
        """Reserve a request slot. Return 0 on success, else seconds to wait."""


class RedisCoordinator:
    def __init__(self, client: redis.Redis, prefix: str = "nightwatch"):
        self.client = client
        self.prefix = prefix

    @classmethod
    def from_url(cls, url: str) -> "RedisCoordinator":
        return cls(redis.Redis.from_url(url, socket_timeout=5, socket_connect_timeout=5))

    def acquire_lock(self, name: str, ttl: int) -> str | None:
        token = uuid.uuid4().hex
        ok = self.client.set(f"{self.prefix}:lock:{name}", token, nx=True, ex=ttl)
        return token if ok else None

    def release_lock(self, name: str, token: str) -> None:
        self.client.eval(_RELEASE, 1, f"{self.prefix}:lock:{name}", token)

    def reserve_slot(self, name: str, interval: float) -> float:
        key = f"{self.prefix}:slot:{name}"
        milliseconds = max(1, int(interval * 1000))
        if self.client.set(key, "1", nx=True, px=milliseconds):
            return 0.0
        remaining = self.client.pttl(key)
        return max(remaining, 10) / 1000


class MemoryCoordinator:
    """Single-process stand-in used by tests and the local CLI."""

    def __init__(self) -> None:
        self._guard = threading.Lock()
        self._locks: dict[str, tuple[str, float]] = {}
        self._slots: dict[str, float] = {}

    def acquire_lock(self, name: str, ttl: int) -> str | None:
        with self._guard:
            held = self._locks.get(name)
            if held and held[1] > time.monotonic():
                return None
            token = uuid.uuid4().hex
            self._locks[name] = (token, time.monotonic() + ttl)
            return token

    def release_lock(self, name: str, token: str) -> None:
        with self._guard:
            if self._locks.get(name, ("", 0))[0] == token:
                del self._locks[name]

    def reserve_slot(self, name: str, interval: float) -> float:
        with self._guard:
            now = time.monotonic()
            free_at = self._slots.get(name, 0.0)
            if free_at > now:
                return free_at - now
            self._slots[name] = now + interval
            return 0.0
