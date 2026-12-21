"""Immediate, token-level revocation for incident response and offboarding.

The JCT format deliberately keeps tokens short lived, but a verifier must be
able to stop an otherwise valid token before its expiry when an agent, session,
or request is compromised. This module defines the small storage boundary used
by the core verifier. Applications may supply their own durable/distributed
implementation; ``InMemoryRevocationStore`` is suitable for a single process.
"""
from __future__ import annotations

import threading
import time
from typing import Protocol

# A revocation is kept past the token's signed expiry for as long as a
# verifier with the default 2-second leeway can still accept the token, plus
# the partial second that integer-second lifetime checks accept.
REVOCATION_RETENTION_SECONDS = 3


class RevocationStore(Protocol):
    """Storage boundary for token IDs revoked through their expiry time."""

    def revoke(self, jti: str, *, expires_at: int) -> None:
        """Revoke ``jti`` until its signed Unix expiry time."""

    def is_revoked(self, jti: str) -> bool:
        """Return whether ``jti`` is currently revoked."""


class InMemoryRevocationStore:
    """Thread-safe, process-local ``RevocationStore`` with automatic expiry.

    Use a shared store such as ``RedisRevocationStore`` when more than one
    verifier process can accept the same token.
    """

    def __init__(self) -> None:
        self._revoked: dict[str, int] = {}
        self._lock = threading.Lock()

    def _purge_expired_unlocked(self, now: float) -> None:
        expired = [jti for jti, expires_at in self._revoked.items() if expires_at <= now]
        for jti in expired:
            del self._revoked[jti]

    def revoke(self, jti: str, *, expires_at: int) -> None:
        now = time.time()
        with self._lock:
            self._purge_expired_unlocked(now)
            until = expires_at + REVOCATION_RETENTION_SECONDS
            if until <= now:
                return
            self._revoked[jti] = max(until, self._revoked.get(jti, 0))

    def is_revoked(self, jti: str) -> bool:
        now = time.time()
        with self._lock:
            self._purge_expired_unlocked(now)
            return jti in self._revoked


class InMemoryDelegationRevocationStore(InMemoryRevocationStore):
    """Track delegation ancestry and cascade revocation to every descendant."""

    def __init__(self) -> None:
        super().__init__()
        self._children: dict[str, dict[str, int]] = {}

    def link(self, parent_jti: str, child_jti: str, *, child_expires_at: int) -> None:
        with self._lock:
            now = time.time()
            self._purge_expired_unlocked(now)
            self._purge_links_unlocked(now)
            self._children.setdefault(parent_jti, {})[child_jti] = child_expires_at
            child_until = child_expires_at + REVOCATION_RETENTION_SECONDS
            if parent_jti in self._revoked and child_until > now:
                self._revoked[child_jti] = max(child_until, self._revoked.get(child_jti, 0))

    def _purge_links_unlocked(self, now: float) -> None:
        for parent, children in list(self._children.items()):
            live = {
                child: expiry
                for child, expiry in children.items()
                if expiry + REVOCATION_RETENTION_SECONDS > now
            }
            if live:
                self._children[parent] = live
            else:
                del self._children[parent]

    def is_revoked(self, jti: str) -> bool:
        now = time.time()
        with self._lock:
            self._purge_expired_unlocked(now)
            self._purge_links_unlocked(now)
            return jti in self._revoked

    def revoke_tree(self, jti: str, *, expires_at: int) -> None:
        """Revoke one authorization and all registered descendants atomically."""
        now = time.time()
        with self._lock:
            self._purge_expired_unlocked(now)
            self._purge_links_unlocked(now)
            pending = [(jti, expires_at)]
            seen: set[str] = set()
            while pending:
                current, current_expiry = pending.pop()
                if current in seen:
                    continue
                seen.add(current)
                current_until = current_expiry + REVOCATION_RETENTION_SECONDS
                if current_until > now:
                    self._revoked[current] = max(current_until, self._revoked.get(current, 0))
                pending.extend(self._children.get(current, {}).items())
