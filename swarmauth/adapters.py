"""Validated OAuth/WIMSE and Microsoft Entra claims adapters."""
from __future__ import annotations

import time
from typing import Any, Callable, Mapping, Optional, Sequence

from swarmauth.exceptions import AuthorizationDetailsError
from swarmauth.middleware import TokenIssuer
from swarmauth.rar import RAR_TYPE, RarGrant, from_authorization_details, validate_ceiling
from swarmauth.token import Constraints, capability_covered, limit_is_wider, strict_value_equal

ClaimsValidator = Callable[[str], Mapping[str, Any]]


class OAuthDelegationAdapter:
    """Exchange an externally validated OAuth credential for a short-lived JCT.

    ``validate`` owns signature, issuer, audience, expiry, and revocation
    checks. This adapter only maps trusted claims into SwarmAuth.

    Two kinds of upstream grant are read:

    - ``scope``: each scope listed in ``scope_to_capability`` becomes that
      capability.
    - ``authorization_details`` (RFC 9396): one object of the SwarmAuth type
      (SPEC.md §14) contributes its ``actions`` when ``target`` is inside its
      ``locations``. Its limits and parameter pins then bound the whole
      issued JCT: caller ``constraints`` may narrow them, never widen them.
      Objects of other types are grants for other resource servers and are
      ignored.
    """

    def __init__(
        self,
        *,
        validate: ClaimsValidator,
        token_issuer: TokenIssuer,
        agent_claim: str = "client_id",
        subject_claim: str = "sub",
        scope_claim: str = "scope",
        details_claim: str = "authorization_details",
    ) -> None:
        self._validate = validate
        self._issuer = token_issuer
        self._agent_claim = agent_claim
        self._subject_claim = subject_claim
        self._scope_claim = scope_claim
        self._details_claim = details_claim

    def exchange(
        self,
        credential: str,
        *,
        target: str,
        scope_to_capability: Optional[Mapping[str, str]] = None,
        constraints: Optional[Constraints] = None,
        ttl_seconds: int = 10,
    ) -> str:
        claims = self._validate(credential)
        agent_id = claims.get(self._agent_claim)
        sponsor = claims.get(self._subject_claim)
        if not isinstance(agent_id, str) or not agent_id or not isinstance(sponsor, str) or not sponsor:
            raise ValueError("validated OAuth claims do not identify both agent and sponsor")
        capabilities: list[str] = []
        if scope_to_capability and self._scope_claim in claims:
            scopes = self._scopes(claims.get(self._scope_claim))
            capabilities = [scope_to_capability[scope] for scope in scopes if scope in scope_to_capability]
        grant = self._details(claims)
        if grant is not None and (not grant.locations or capability_covered(target, grant.locations)):
            for capability in capabilities:
                if any(
                    capability_covered(capability, [excluded]) or capability_covered(excluded, [capability])
                    for excluded in grant.exclusions
                ):
                    raise ValueError(f"validated authorization_details exclude '{capability}'")
            capabilities.extend(action for action in grant.actions if action not in capabilities)
            constraints = self._bounded(grant, constraints)
        if not capabilities:
            raise ValueError("validated OAuth credential grants no mapped SwarmAuth capability")
        remaining = self._remaining_ttl(claims)
        return self._issuer.issue(
            iss=agent_id,
            sub=target,
            capabilities=capabilities,
            constraints=constraints,
            ttl_seconds=min(ttl_seconds, remaining),
        )

    def ceiling(self, credential: str) -> Optional[RarGrant]:
        """The SwarmAuth authorization_details of a validated credential, if any.

        Register it with ``KeyRegistry.set_ceiling(agent_id, ...)`` to make
        the upstream identity grant a ceiling that every token for that
        agent is checked against at verification time (SPEC.md §14.6).
        """
        return self._details(self._validate(credential))

    def _details(self, claims: Mapping[str, Any]) -> Optional[RarGrant]:
        value = claims.get(self._details_claim)
        if value is None:
            return None
        if not isinstance(value, list):
            raise AuthorizationDetailsError("validated authorization_details claim must be an array")
        if not any(isinstance(item, Mapping) and item.get("type") == RAR_TYPE for item in value):
            return None
        return validate_ceiling(from_authorization_details(value))

    @staticmethod
    def _bounded(grant: RarGrant, constraints: Optional[Constraints]) -> Constraints:
        limit = grant.constraints
        if constraints is None:
            return limit.model_copy(deep=True)
        for name in ("max_calls", "max_amount_usd", "rate_limit_per_min"):
            if limit_is_wider(getattr(constraints, name), getattr(limit, name)):
                raise ValueError(f"requested {name} exceeds the validated authorization_details")
        for key, expected in limit.allowed_params.items():
            if key not in constraints.allowed_params or not strict_value_equal(constraints.allowed_params[key], expected):
                raise ValueError(f"requested constraints drop or change pinned parameter '{key}'")
        return constraints

    @staticmethod
    def _scopes(value: Any) -> Sequence[str]:
        if isinstance(value, str):
            return value.split()
        if isinstance(value, list) and all(isinstance(item, str) for item in value):
            return value
        raise ValueError("validated OAuth scope claim is invalid")

    @staticmethod
    def _remaining_ttl(claims: Mapping[str, Any]) -> int:
        expires_at = claims.get("exp")
        if not isinstance(expires_at, int):
            raise ValueError("validated OAuth claims require integer exp")
        remaining = expires_at - int(time.time())
        if remaining < 1:
            raise ValueError("validated OAuth credential has expired")
        return remaining


class WIMSEClaimsAdapter(OAuthDelegationAdapter):
    """Preset for validated WIMSE workload/agent identity assertions."""

    def __init__(self, *, validate: ClaimsValidator, token_issuer: TokenIssuer) -> None:
        super().__init__(
            validate=validate,
            token_issuer=token_issuer,
            agent_claim="sub",
            subject_claim="sponsor",
            scope_claim="scope",
        )


class EntraAgentAdapter(OAuthDelegationAdapter):
    """Map validated Entra Agent ID/OBO claims without embedding Microsoft SDKs."""

    def __init__(self, *, validate: ClaimsValidator, token_issuer: TokenIssuer) -> None:
        super().__init__(
            validate=validate,
            token_issuer=token_issuer,
            agent_claim="azp",
            subject_claim="sub",
            scope_claim="scp",
        )
