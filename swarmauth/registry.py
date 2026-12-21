"""Key registry: maps issuer agent IDs to their trusted Ed25519 public key(s),
supporting zero-downtime key rotation and immediate revocation.

Without a registry, a verifier must hardcode one `issuer_public_key` per call
(fine for the two-agent examples in the README, unrealistic for a swarm with
many issuing agents). A `KeyRegistry` lets a verifier trust many issuers at
once and look the right key up by the token's `iss` claim -- and lets an
issuer rotate its signing key without a hard cutover: register the new key
with `rotate=True` and both keys verify until the old one is explicitly
revoked or the registry drops it.
"""
from __future__ import annotations

import threading
from typing import TYPE_CHECKING, Optional

from swarmauth.exceptions import UnknownIssuerError

if TYPE_CHECKING:  # pragma: no cover - import cycle: rar -> token -> registry
    from swarmauth.rar import RarGrant


class KeyRegistry:
    """Thread-safe map of issuer agent ID -> trusted raw Ed25519 public key(s).

    Multiple keys can be valid for one issuer at once, newest first, so a
    verifier accepts tokens signed by either an issuer's current or
    just-superseded key during a rotation window.
    """

    def __init__(self) -> None:
        self._keys: dict[str, list[bytes]] = {}
        self._holders: dict[str, list[bytes]] = {}
        self._ceilings: dict[str, "RarGrant"] = {}
        self._lock = threading.Lock()

    def register(
        self, iss: str, public_key: bytes, *, rotate: bool = False, ceiling: Optional["RarGrant"] = None
    ) -> None:
        """Trust `public_key` for issuer `iss`.

        `rotate=False` (default): this becomes the issuer's only trusted key,
        immediately invalidating any previously registered key for `iss` --
        use this for first registration or a hard key replacement.

        `rotate=True`: `public_key` is added ahead of the issuer's existing
        key(s) rather than replacing them, so tokens signed by the old key
        keep verifying during a rollover window. Call `revoke` once the old
        key is fully retired.

        `ceiling`, when given, is also registered as the issuer's ceiling
        (see `set_ceiling`). Omitting it keeps any ceiling already set, so a
        key rotation can never silently widen an issuer.
        """
        checked = _validated_ceiling(ceiling)
        with self._lock:
            if checked is not None:
                self._ceilings[iss] = checked
            if rotate and iss in self._keys:
                existing = [k for k in self._keys[iss] if k != public_key]
                self._keys[iss] = [public_key, *existing]
            else:
                self._keys[iss] = [public_key]

    def revoke(self, iss: str, public_key: bytes) -> None:
        """Stop trusting `public_key` for `iss` immediately (e.g. a compromised key)."""
        with self._lock:
            remaining = [k for k in self._keys.get(iss, []) if k != public_key]
            if remaining:
                self._keys[iss] = remaining
            else:
                self._keys.pop(iss, None)

    def revoke_issuer(self, iss: str) -> None:
        """Stop trusting every root and holder key for `iss`, and drop its ceiling."""
        with self._lock:
            self._keys.pop(iss, None)
            self._holders.pop(iss, None)
            self._ceilings.pop(iss, None)

    def set_ceiling(self, iss: str, ceiling: Optional["RarGrant"]) -> None:
        """Register the most `iss` may ever authorize, checked at every verification.

        `ceiling` is a parsed SwarmAuth authorization_details object
        (`swarmauth.rar.from_authorization_details`), for example the
        identity grant an upstream OAuth server issued to that agent. With a
        ceiling set, a token signed for `iss` -- as a root or as a holder --
        is rejected with PolicyViolationError unless its audience,
        capabilities, limits, pins and delegation all fit inside it (SPEC.md
        §14.6). `None` removes the ceiling.
        """
        checked = _validated_ceiling(ceiling)
        with self._lock:
            if checked is None:
                self._ceilings.pop(iss, None)
            else:
                self._ceilings[iss] = checked

    def ceiling_for(self, iss: str) -> Optional["RarGrant"]:
        """The ceiling registered for `iss`, or None when it has none."""
        with self._lock:
            return self._ceilings.get(iss)

    def register_holder(self, iss: str, public_key: bytes, *, ceiling: Optional["RarGrant"] = None) -> None:
        """Trust `public_key` to sign one attenuated child for `iss`.

        Holder keys are not roots of trust. A token with no `prf` is never
        accepted under a holder key, so a worker who can narrow a grant
        cannot mint a fresh grant of their own. `ceiling` works as in
        `register`.
        """
        checked = _validated_ceiling(ceiling)
        with self._lock:
            if checked is not None:
                self._ceilings[iss] = checked
            existing = [key for key in self._holders.get(iss, []) if key != public_key]
            self._holders[iss] = [public_key, *existing]

    def replace(self, iss: str, public_key: bytes, *, holder: bool) -> None:
        """Replace an issuer's trust role and remove the superseded namespace."""
        with self._lock:
            if holder:
                self._keys.pop(iss, None)
                self._holders[iss] = [public_key]
            else:
                self._holders.pop(iss, None)
                self._keys[iss] = [public_key]

    def revoke_holder(self, iss: str, public_key: bytes) -> None:
        """Stop trusting `public_key` as a delegation holder for `iss`."""
        with self._lock:
            remaining = [key for key in self._holders.get(iss, []) if key != public_key]
            if remaining:
                self._holders[iss] = remaining
            else:
                self._holders.pop(iss, None)

    def keys_for(self, iss: str) -> list[bytes]:
        """Return the trusted public key(s) for `iss`, newest first.

        Raises UnknownIssuerError if no key has ever been registered for
        `iss` -- distinct from a token failing signature verification, since
        an unrecognized issuer is a policy/registration gap, not a forgery.
        """
        with self._lock:
            keys = self._keys.get(iss)
        if not keys:
            raise UnknownIssuerError(f"No trusted key registered for issuer '{iss}'")
        return list(keys)

    def holder_keys_for(self, iss: str) -> list[bytes]:
        """Return holder keys for `iss`.

        Raises UnknownIssuerError when this verifier has no holder key for
        `iss`. That is a registration gap, not a bad signature.
        """
        with self._lock:
            keys = self._holders.get(iss)
        if not keys:
            raise UnknownIssuerError(f"No holder key registered for delegate '{iss}'")
        return list(keys)

    def is_known(self, iss: str) -> bool:
        with self._lock:
            return iss in self._keys and bool(self._keys[iss])

    def snapshot(self, iss: str) -> tuple[list[bytes], list[bytes]]:
        """Return root and holder trust for transactional state restoration."""
        with self._lock:
            return list(self._keys.get(iss, [])), list(self._holders.get(iss, []))

    def restore(self, iss: str, roots: list[bytes], holders: list[bytes]) -> None:
        """Restore a snapshot captured before a failed durable mutation."""
        with self._lock:
            if roots:
                self._keys[iss] = list(roots)
            else:
                self._keys.pop(iss, None)
            if holders:
                self._holders[iss] = list(holders)
            else:
                self._holders.pop(iss, None)


def _validated_ceiling(ceiling: Optional["RarGrant"]) -> Optional["RarGrant"]:
    if ceiling is None:
        return None
    from swarmauth.rar import validate_ceiling

    return validate_ceiling(ceiling)
