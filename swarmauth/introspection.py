"""RFC 7662 token introspection for JCTs, with RFC 9396 authorization_details.

An OAuth gateway that already calls an introspection endpoint can read a
SwarmAuth grant without parsing the JCT: the response carries the grant as
``authorization_details`` at its top level (RFC 9396 §9.2). Nothing about the
JCT changes, so every existing verifier keeps working.

The response renames JCT claims to their OAuth meaning every time (SPEC.md
§14.4): JCT ``iss`` is the calling agent and becomes ``client_id``; JCT
``sub`` is the target and becomes ``aud``. JWT ``sub`` (the principal) is
never filled from JCT ``sub``.
"""
from __future__ import annotations

from typing import Any, Optional

from swarmauth.exceptions import SwarmAuthError
from swarmauth.rar import to_authorization_details
from swarmauth.registry import KeyRegistry
from swarmauth.revocation import RevocationStore
from swarmauth.token import CapabilityToken

INACTIVE: dict[str, Any] = {"active": False}


def introspect(
    token: str,
    *,
    key_registry: KeyRegistry,
    revocation_store: Optional[RevocationStore] = None,
    issuer: Optional[str] = None,
    leeway_seconds: int = 2,
) -> dict[str, Any]:
    """Return an RFC 7662 introspection response for ``token``.

    The token goes through SPEC.md §4 steps 1-10 (signature, trusted key,
    lifetime, revocation, delegation) plus the issuer ceiling (§14.6). Any
    failure, including a delegable token that is not an execution
    credential, answers ``{"active": false}`` and nothing else, as RFC 7662
    §2.2 asks, so the endpoint does not explain why a token was refused.

    ``issuer`` is the OAuth issuer identifier of this deployment (a URL).
    It is returned as ``iss`` when given; the agent id is never put there.

    Usage limits are not consumed here. ``limits`` in the returned object
    hold only at a verifier that shares the usage tracker (SPEC.md §14.5).
    """
    if not isinstance(token, str) or not token:
        return dict(INACTIVE)
    try:
        claims = CapabilityToken.verify(
            token,
            key_registry=key_registry,
            revocation_store=revocation_store,
            leeway_seconds=leeway_seconds,
        )
        details = to_authorization_details(claims)
    except (SwarmAuthError, ValueError):
        return dict(INACTIVE)
    response: dict[str, Any] = {
        "active": True,
        "client_id": claims.iss,
        "aud": claims.sub,
        "iat": claims.iat,
        "exp": claims.exp,
        "jti": claims.jti,
        "token_type": "JCT",
        "authorization_details": [details],
    }
    if issuer is not None:
        response["iss"] = issuer
    return response
