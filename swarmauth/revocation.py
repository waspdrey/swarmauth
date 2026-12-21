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

# The largest clock-skew allowance a verifier accepts. Revocations and usage
# records are only kept this long past a token's expiry, so a larger leeway
# would let a revoked or spent token through once they are forgotten.
MAX_LEEWAY_SECONDS = 2

# A revocation is kept past the token's signed expiry for as long as a
# verifier with the maximum leeway can still accept the token, plus the
# partial second that integer-second lifetime checks accept.
REVOCATION_RETENTION_SECONDS = MAX_LEEWAY_SECONDS + 1


def token_key(iss: str, jti: str) -> str:
    """The key a revocation is stored under: the token's issuer and ``jti``.

    A ``jti`` is chosen by whoever signs the token, so a delegate could give
    its own child another grant's ``jti``. Keying by ``jti`` alone would then
    let revoking that child, or the delegate's tree, revoke the other grant's
    token too. The issuer is authenticated by the signature and length-prefixed
    here, so no two (iss, jti) pairs share a key. The prefix counts UTF-8
    bytes, so every SDK files the same issuer under the same key (SPEC.md §9).
    """
    if not isinstance(iss, str) or not iss:
        raise TypeError("iss must be a non-empty string")
    if not isinstance(jti, str):
        raise TypeError("jti must be a string")
    return f"{len(iss.encode('utf-8', 'surrogatepass'))}:{iss}:{jti}"


class RevocationStore(Protocol):
    """Storage boundary for tokens revoked through their expiry time.

    A token is named by its issuer and ``jti`` together (see ``token_key``).
    """

    def revoke(self, iss: str, jti: str, *, expires_at: int) -> None:
        """Revoke the token ``(iss, jti)`` until its signed Unix expiry time."""

    def is_revoked(self, iss: str, jti: str) -> bool:
        """Return whether the token ``(iss, jti)`` is currently revoked."""


class InMemoryRevocationStore:
    """Thread-safe, process-local ``RevocationStore`` with automatic expiry.

    Use a shared store such as ``RedisRevocationStore`` when more than one
    verifier process can accept the same token.
    """

    def __init__(self) -> None:
        self._revoked: dict[str, int] = {}
        self._lock = threading.Lock()

    def _purge_expired_unlocked(self, now: float) -> None:
        expired = [key for key, expires_at in self._revoked.items() if expires_at <= now]
        for key in expired:
            del self._revoked[key]

    def _mark_unlocked(self, key: str, expires_at: int, now: float) -> None:
        until = expires_at + REVOCATION_RETENTION_SECONDS
        if until > now:
            self._revoked[key] = max(until, self._revoked.get(key, 0))

    def revoke(self, iss: str, jti: str, *, expires_at: int) -> None:
        key = token_key(iss, jti)
        now = time.time()
        with self._lock:
            self._purge_expired_unlocked(now)
            self._mark_unlocked(key, expires_at, now)

    def is_revoked(self, iss: str, jti: str) -> bool:
        key = token_key(iss, jti)
        now = time.time()
        with self._lock:
            self._purge_expired_unlocked(now)
            return key in self._revoked


class InMemoryDelegationRevocationStore(InMemoryRevocationStore):
    """Track delegation ancestry and cascade revocation to every descendant."""

    def __init__(self) -> None:
        super().__init__()
        self._children: dict[str, dict[str, int]] = {}

    def link(
        self,
        *,
        parent_iss: str,
        parent_jti: str,
        child_iss: str,
        child_jti: str,
        child_expires_at: int,
    ) -> None:
        """Record that the child token was derived from the parent token.

        A child linked to an already-revoked parent is revoked at once.
        """
        parent = token_key(parent_iss, parent_jti)
        child = token_key(child_iss, child_jti)
        with self._lock:
            now = time.time()
            self._purge_expired_unlocked(now)
            self._purge_links_unlocked(now)
            if child_expires_at + REVOCATION_RETENTION_SECONDS <= now:
                return
            kids = self._children.setdefault(parent, {})
            kids[child] = max(child_expires_at, kids.get(child, 0))
            if parent in self._revoked:
                self._revoke_tree_unlocked(child, child_expires_at, now)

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

    def is_revoked(self, iss: str, jti: str) -> bool:
        key = token_key(iss, jti)
        now = time.time()
        with self._lock:
            self._purge_expired_unlocked(now)
            self._purge_links_unlocked(now)
            return key in self._revoked

    def revoke_tree(self, iss: str, jti: str, *, expires_at: int) -> None:
        """Revoke one authorization and all registered descendants atomically."""
        key = token_key(iss, jti)
        now = time.time()
        with self._lock:
            self._purge_expired_unlocked(now)
            self._purge_links_unlocked(now)
            self._revoke_tree_unlocked(key, expires_at, now)

    def _revoke_tree_unlocked(self, key: str, expires_at: int, now: float) -> None:
        pending = [(key, expires_at)]
        seen: set[str] = set()
        while pending:
            current, current_expiry = pending.pop()
            if current in seen:
                continue
            seen.add(current)
            self._mark_unlocked(current, current_expiry, now)
            pending.extend(self._children.get(current, {}).items())
