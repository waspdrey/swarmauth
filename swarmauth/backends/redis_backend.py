"""Distributed usage tracking backed by Redis.

`swarmauth.middleware.UsageTracker` is in-memory and process-local -- correct
for a single verifier process, but a swarm often has many verifier processes
(or machines) enforcing the same token's `max_calls` / `max_amount_usd` /
`rate_limit_per_min`. `RedisUsageTracker` enforces the identical constraint
logic atomically across all of them, using the same duck-typed
`check_and_record(claims, *, amount=0.0)` interface as `UsageTracker`, so it
drops into `swarmauth.guard(..., tracker=...)` unchanged.

Requires the optional `redis` extra: `pip install swarmauth[redis]`.

Design notes
------------
- State is keyed by the token's issuer and `jti` (`swarmauth.middleware.usage_key`),
  exactly like `UsageTracker`. Earlier releases keyed it by `jti` alone, and
  the two formats are not read together. When upgrading, stop every old
  verifier and wait at least 35 seconds (the 30s lifetime ceiling, 2s of
  leeway at each end, plus 1s) before an upgraded verifier accepts tokens; a new
  `key_prefix` does not shorten that wait. Otherwise a `max_calls=1` token
  spent on an old verifier could be accepted once more by an upgraded one
  until it expires.
- Redis keys are given a TTL instead of being manually cleaned up: since
  every JCT expires within `swarmauth.token.MAX_TTL_SECONDS` (30s) and a
  verifier must independently reject an expired token anyway, there is never
  a legitimate reason to query a jti's usage after that window -- so letting
  Redis expire the key is both correct and avoids unbounded key growth.
- Correctness under concurrent verifiers uses Redis's optimistic-locking
  WATCH/MULTI/EXEC, not a Lua script: all reads used for the constraint
  checks happen before WATCH is committed to a transaction, and all writes
  are queued inside MULTI, so a concurrent modification during the check
  aborts and retries the whole check-and-record rather than applying a
  partial update. This is verified in `tests/test_redis_backend.py` against
  a real `fakeredis` server (no live Redis required to run those tests).
"""
from __future__ import annotations

import math
import time
import uuid
from types import ModuleType
from typing import TYPE_CHECKING, Any, Sequence

from swarmauth.exceptions import ConstraintViolationError
from swarmauth.middleware import usage_key
from swarmauth.revocation import REVOCATION_RETENTION_SECONDS, token_key
from swarmauth.token import MAX_TTL_SECONDS, CapabilityClaims

if TYPE_CHECKING:
    import redis as redis_module

_redis: "ModuleType | None"
try:
    import redis as _redis
except ImportError:
    _redis = None


class RedisUsageTracker:
    """Redis-backed equivalent of `swarmauth.middleware.UsageTracker`.

    Pass any `redis.Redis`-compatible client (a real one, or a test double
    like `fakeredis.FakeStrictRedis()`) -- this class only calls documented
    public redis-py client/pipeline methods.
    """

    def __init__(
        self,
        client: "redis_module.Redis",
        *,
        key_prefix: str = "swarmauth:usage:",
        key_ttl_seconds: int = MAX_TTL_SECONDS + 30,
    ) -> None:
        if _redis is None:
            raise ImportError("RedisUsageTracker requires the 'redis' package: pip install swarmauth[redis]")
        self._redis = client
        self._key_prefix = key_prefix
        self._key_ttl_seconds = key_ttl_seconds

    def _hash_key(self, claims: CapabilityClaims) -> str:
        return f"{self._key_prefix}{usage_key(claims)}"

    def _zset_key(self, claims: CapabilityClaims) -> str:
        return f"{self._key_prefix}{usage_key(claims)}:calls"

    def check_and_record(self, claims: CapabilityClaims, *, amount: float = 0.0) -> None:
        self.check_and_record_chain([claims], amount=amount)

    def check_and_record_chain(self, chain: Sequence[CapabilityClaims], *, amount: float = 0.0) -> None:
        """Reserve one call against every token in `chain` atomically, or none.

        Same contract as `UsageTracker.check_and_record_chain`: for a
        delegated token pass ``[parent, child]`` so every child of one parent
        draws on the parent's shared allowance. All keys of the chain are
        WATCHed together, so a concurrent reservation on the parent through a
        sibling aborts and retries this one.
        """
        if not chain:
            raise ValueError("chain must contain at least one token")
        if len({usage_key(claims) for claims in chain}) != len(chain):
            raise ConstraintViolationError("Delegation token IDs must be distinct", constraint="max_calls")
        keys = [(claims, self._hash_key(claims), self._zset_key(claims)) for claims in chain]
        watched = [key for _claims, hash_key, zset_key in keys for key in (hash_key, zset_key)]
        if len(set(watched)) != len(watched):
            # Distinct records can still collide physically (a jti ending in
            # ":calls" names another token's rate-limit key). A failed command
            # inside MULTI would leave the other increments applied.
            raise ConstraintViolationError("Delegation token IDs map to overlapping usage keys", constraint="max_calls")

        # The `with` block's __exit__ resets the pipeline (unwatch + discard
        # any queued commands) on any exit path, including an exception, so
        # a ConstraintViolationError raised below never leaves a dangling
        # WATCH or a half-built MULTI on the connection.
        with self._redis.pipeline() as pipe:
            while True:
                pipe.watch(*watched)  # type: ignore[no-untyped-call]  # redis-py's Pipeline.watch itself has no type annotations
                now = time.time()

                # Reads only, before MULTI: writing to a watched key here
                # (even a "cleanup" write) would self-invalidate the
                # transaction on every attempt.
                for claims, hash_key, zset_key in keys:
                    self._check_one(pipe, claims, hash_key, zset_key, amount=amount, now=now)

                member = f"{now!r}:{uuid.uuid4().hex}"
                pipe.multi()
                for _claims, hash_key, zset_key in keys:
                    pipe.hincrby(hash_key, "calls", 1)
                    pipe.hincrbyfloat(hash_key, "amount", amount)
                    pipe.zadd(zset_key, {member: now})
                    pipe.zremrangebyscore(zset_key, 0, now - 60)
                    pipe.expire(hash_key, self._key_ttl_seconds)
                    pipe.expire(zset_key, self._key_ttl_seconds)
                try:
                    pipe.execute()
                    return
                except _redis.WatchError:  # type: ignore[union-attr]  # non-None: __init__ already required the 'redis' package
                    continue

    @staticmethod
    def _check_one(
        pipe: Any,
        claims: CapabilityClaims,
        hash_key: str,
        zset_key: str,
        *,
        amount: float,
        now: float,
    ) -> None:
        constraints = claims.constraints
        current_calls = int(pipe.hget(hash_key, "calls") or 0)
        current_amount = float(pipe.hget(hash_key, "amount") or 0.0)
        recent_count = 0
        if constraints.rate_limit_per_min is not None:
            recent_count = int(pipe.zcount(zset_key, now - 60, "+inf"))

        if constraints.max_calls is not None and current_calls + 1 > constraints.max_calls:
            raise ConstraintViolationError(
                f"Token {claims.jti} already used {current_calls}/{constraints.max_calls} calls",
                constraint="max_calls",
            )
        if constraints.max_amount_usd is not None and current_amount + amount > constraints.max_amount_usd:
            remaining = constraints.max_amount_usd - current_amount
            raise ConstraintViolationError(
                f"Amount {amount} would exceed remaining budget ({remaining:.2f} of {constraints.max_amount_usd})",
                constraint="max_amount_usd",
            )
        if constraints.rate_limit_per_min is not None and recent_count + 1 > constraints.rate_limit_per_min:
            raise ConstraintViolationError(
                f"Rate limit exceeded: {recent_count}/{constraints.rate_limit_per_min} calls in last 60s",
                constraint="rate_limit_per_min",
            )


class RedisRevocationStore:
    """Redis-backed token revocation shared by every verifier process.

    A revoked token, keyed by issuer and ``jti`` (``token_key``), is stored
    through its signed expiry plus the verifier
    leeway (`REVOCATION_RETENTION_SECONDS`), so the store remains bounded
    without a background cleanup job.

    Earlier releases keyed revocations by ``jti`` alone, and the two formats
    are not read together. Before upgraded verifiers accept traffic, revoke
    again every token that must stay revoked, or stop every old verifier and
    wait at least 35 seconds. Revocations of ``FinalConsequenceAuthorizer``
    envelopes last until each envelope's own ``expires_at``, which can be
    later, so revoke those again rather than wait. A rollback loses every
    revocation made in the new format the same way.
    """

    def __init__(self, client: "redis_module.Redis", *, key_prefix: str = "swarmauth:revoked:") -> None:
        if _redis is None:
            raise ImportError("RedisRevocationStore requires the 'redis' package: pip install swarmauth[redis]")
        self._redis = client
        self._key_prefix = key_prefix

    def revoke(self, iss: str, jti: str, *, expires_at: int) -> None:
        key = self._key(iss, jti)
        ttl_seconds = math.ceil(expires_at + REVOCATION_RETENTION_SECONDS - time.time())
        if ttl_seconds <= 0:
            return
        self._redis.set(key, "1", ex=ttl_seconds)

    def is_revoked(self, iss: str, jti: str) -> bool:
        return self._redis.exists(self._key(iss, jti)) == 1

    def _key(self, iss: str, jti: str) -> str:
        return f"{self._key_prefix}{token_key(iss, jti)}"
