"""OAuth 2.0 Rich Authorization Requests (RFC 9396) profile for SwarmAuth.

A verified JCT is SwarmAuth's execution credential and stays that way. This
module publishes the same grant as one RFC 9396 ``authorization_details``
object of the SwarmAuth type (SPEC.md §14), so OAuth gateways and
authorization servers can read a SwarmAuth grant without learning the JCT
format:

- :func:`to_authorization_details` projects verified claims into the object.
- :func:`from_authorization_details` parses and validates an object (or an
  ``authorization_details`` array) back into a :class:`RarGrant`.
- :func:`assert_within_ceiling` is the verifier ceiling (SPEC.md §14.6): a
  token whose issuer has a registered ceiling must fit inside it.

The projection never changes the JCT's signed bytes. It is a view of a token
that was already verified, not a second credential.
"""
from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any, Mapping, Optional, Sequence

from swarmauth.exceptions import AuthorizationDetailsError, PolicyViolationError
from swarmauth.token import (
    CapabilityClaims,
    CapabilityToken,
    Constraints,
    capability_covered,
    limit_is_wider,
    strict_value_equal,
)

RAR_TYPE = "https://waspdrey.github.io/swarmauth/rar/capability/v1"
"""The RFC 9396 ``type`` identifier of SwarmAuth's authorization_details object."""

AMOUNT_CURRENCY = "USD"

_TOP_LEVEL_FIELDS = frozenset(
    {
        "type",
        "locations",
        "actions",
        "limits",
        "params",
        "delegation",
        "parent",
        "approval",
        "purpose",
        "accountable_owner",
        "exclusions",
    }
)
_LIMIT_FIELDS = frozenset({"max_calls", "max_amount", "rate_limit_per_min"})
_AMOUNT_TEXT = re.compile(r"^(0|[1-9][0-9]*)(\.[0-9]+)?$")
_HEX_SHA256 = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class ParentRef:
    """Audit pointer from a delegated child to the parent JCT it narrows."""

    iss: str
    jti: str
    token_hash: str


@dataclass(frozen=True)
class RarGrant:
    """One parsed SwarmAuth ``authorization_details`` object.

    ``locations`` empty means the object names no audience. That is valid for
    a verifier ceiling (any audience) and never produced by a projection,
    which always carries the token's ``sub``.
    """

    actions: tuple[str, ...]
    locations: tuple[str, ...] = ()
    constraints: Constraints = field(default_factory=Constraints)
    delegate: Optional[str] = None
    parent: Optional[ParentRef] = None
    approval_required: bool = False
    approval_call_hash: Optional[str] = None
    purpose: Optional[str] = None
    accountable_owner: Optional[str] = None
    exclusions: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize back to the wire object (the inverse of parsing)."""
        result: dict[str, Any] = {"type": RAR_TYPE}
        if self.locations:
            result["locations"] = list(self.locations)
        result["actions"] = list(self.actions)
        limits = _limits_wire(self.constraints)
        if limits:
            result["limits"] = limits
        if self.constraints.allowed_params:
            result["params"] = dict(self.constraints.allowed_params)
        if self.delegate is not None:
            result["delegation"] = {"may_delegate_to": self.delegate}
        if self.parent is not None:
            result["parent"] = {
                "iss": self.parent.iss,
                "jti": self.parent.jti,
                "token_hash": self.parent.token_hash,
            }
        if self.approval_required or self.approval_call_hash is not None:
            approval: dict[str, Any] = {"required": True}
            if self.approval_call_hash is not None:
                approval["call_hash"] = self.approval_call_hash
            result["approval"] = approval
        if self.purpose is not None:
            result["purpose"] = self.purpose
        if self.accountable_owner is not None:
            result["accountable_owner"] = self.accountable_owner
        if self.exclusions:
            result["exclusions"] = list(self.exclusions)
        return result


def format_amount(value: float) -> str:
    """Decimal string for an amount: shortest round-trip digits, no exponent.

    ``1000.0`` -> ``"1000.0"``, ``0.1`` -> ``"0.1"``, ``1e-05`` ->
    ``"0.00001"``. An integral amount keeps one ``.0`` so the text is the
    same in every SDK. RFC 9396's own payment example carries amounts as
    strings, which also keeps JSON number formatting out of the comparison.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise AuthorizationDetailsError("amount must be a number")
    number = float(value)
    if not math.isfinite(number) or number < 0:
        raise AuthorizationDetailsError("amount must be a finite, non-negative number")
    text = format(Decimal(repr(number)), "f")
    if "." not in text:
        text += ".0"
    return text


def parse_amount(text: Any) -> float:
    """Inverse of :func:`format_amount`; rejects exponents, signs and padding."""
    if not isinstance(text, str) or not _AMOUNT_TEXT.match(text):
        raise AuthorizationDetailsError("limits.max_amount.amount must be a plain decimal string")
    number = float(text)
    if not math.isfinite(number):
        raise AuthorizationDetailsError("limits.max_amount.amount is out of range")
    return number


def parent_token_hash(parent_token: str) -> str:
    """SHA-256 hex of a parent JCT's compact serialization (same as the envelope)."""
    return hashlib.sha256(parent_token.encode("ascii")).hexdigest()


def _limits_wire(constraints: Constraints) -> dict[str, Any]:
    limits: dict[str, Any] = {}
    if constraints.max_calls is not None:
        limits["max_calls"] = constraints.max_calls
    if constraints.max_amount_usd is not None:
        limits["max_amount"] = {
            "currency": AMOUNT_CURRENCY,
            "amount": format_amount(constraints.max_amount_usd),
        }
    if constraints.rate_limit_per_min is not None:
        limits["rate_limit_per_min"] = constraints.rate_limit_per_min
    return limits


def to_authorization_details(
    claims: CapabilityClaims,
    *,
    approval_call_hash: Optional[str] = None,
    purpose: Optional[str] = None,
    accountable_owner: Optional[str] = None,
    exclusions: Optional[Sequence[str]] = None,
) -> dict[str, Any]:
    """Project verified JCT claims into one SwarmAuth authorization_details object.

    Pass claims from :meth:`CapabilityToken.verify`; projecting an unverified
    token publishes a grant nobody checked. ``iat``, ``exp`` and ``jti`` are
    not part of the object: they belong at the top level of an introspection
    response or access token (RFC 9396 §9).

    ``approval_call_hash`` is added by the issuer once a human approved the
    exact call (RFC 9396 §7.1 enrichment; see :func:`swarmauth.approvals.call_hash`).
    """
    parent: Optional[ParentRef] = None
    if claims.prf is not None:
        _header, parent_claims, _signing_input = CapabilityToken.parse(claims.prf)
        parent = ParentRef(iss=parent_claims.iss, jti=parent_claims.jti, token_hash=parent_token_hash(claims.prf))
    if approval_call_hash is not None and not _HEX_SHA256.match(approval_call_hash):
        raise AuthorizationDetailsError("approval_call_hash must be 64 lowercase hex characters")
    grant = RarGrant(
        actions=tuple(claims.capabilities),
        locations=(claims.sub,),
        constraints=claims.constraints,
        delegate=claims.dlg,
        parent=parent,
        approval_required=approval_call_hash is not None,
        approval_call_hash=approval_call_hash,
        purpose=_optional_text(purpose, "purpose"),
        accountable_owner=_optional_text(accountable_owner, "accountable_owner"),
        exclusions=_string_list(list(exclusions), "exclusions", allow_empty=True) if exclusions else (),
    )
    return grant.to_dict()


def from_authorization_details(value: Any) -> RarGrant:
    """Parse one SwarmAuth object, or pick it out of an authorization_details array.

    In an array, objects of other types are separate grants for other
    resource servers (RFC 9396 §2.2) and are ignored here. Exactly one object
    of the SwarmAuth type must be present: limits are shared by every
    capability in a token, so two objects would read as two budgets.

    Unknown fields anywhere in the SwarmAuth object reject the whole object
    (RFC 9396 §5 asks the same of an authorization server).
    """
    if isinstance(value, list):
        ours = [item for item in value if isinstance(item, Mapping) and item.get("type") == RAR_TYPE]
        if any(not isinstance(item, Mapping) or not isinstance(item.get("type"), str) for item in value):
            raise AuthorizationDetailsError("every authorization_details entry must be an object with a string type")
        if len(ours) != 1:
            raise AuthorizationDetailsError(
                f"expected exactly one authorization_details object of type {RAR_TYPE}, found {len(ours)}"
            )
        return _parse_object(ours[0])
    if isinstance(value, Mapping):
        return _parse_object(value)
    raise AuthorizationDetailsError("authorization_details must be an object or an array of objects")


def _parse_object(value: Mapping[str, Any]) -> RarGrant:
    if value.get("type") != RAR_TYPE:
        raise AuthorizationDetailsError(f"authorization_details type must be {RAR_TYPE}")
    unknown = set(value) - _TOP_LEVEL_FIELDS
    if unknown:
        raise AuthorizationDetailsError(f"unknown authorization_details fields: {', '.join(sorted(unknown))}")

    locations: tuple[str, ...] = ()
    if "locations" in value:
        locations = _string_list(value["locations"], "locations", allow_empty=False)
    if "actions" not in value:
        raise AuthorizationDetailsError("authorization_details requires actions")
    actions = _string_list(value["actions"], "actions", allow_empty=False)

    constraint_values: dict[str, Any] = {}
    if "limits" in value:
        limits = value["limits"]
        if not isinstance(limits, Mapping) or not limits:
            raise AuthorizationDetailsError("limits must be a non-empty object when present")
        unknown_limits = set(limits) - _LIMIT_FIELDS
        if unknown_limits:
            raise AuthorizationDetailsError(f"unknown limits fields: {', '.join(sorted(unknown_limits))}")
        for name in ("max_calls", "rate_limit_per_min"):
            if name in limits:
                constraint_values[name] = _count(limits[name], f"limits.{name}")
        if "max_amount" in limits:
            amount = limits["max_amount"]
            if not isinstance(amount, Mapping) or set(amount) != {"currency", "amount"}:
                raise AuthorizationDetailsError("limits.max_amount must have exactly currency and amount")
            if amount["currency"] != AMOUNT_CURRENCY:
                raise AuthorizationDetailsError(f"limits.max_amount.currency must be {AMOUNT_CURRENCY}")
            constraint_values["max_amount_usd"] = parse_amount(amount["amount"])
    if "params" in value:
        params = value["params"]
        if not isinstance(params, Mapping) or not params:
            raise AuthorizationDetailsError("params must be a non-empty object when present")
        constraint_values["allowed_params"] = dict(params)
    try:
        constraints = Constraints(**constraint_values)
    except ValueError as exc:
        raise AuthorizationDetailsError(f"invalid limits or params: {exc}") from exc

    delegate: Optional[str] = None
    if "delegation" in value:
        delegation = value["delegation"]
        if not isinstance(delegation, Mapping) or set(delegation) != {"may_delegate_to"}:
            raise AuthorizationDetailsError("delegation must have exactly may_delegate_to")
        delegate = _required_text(delegation["may_delegate_to"], "delegation.may_delegate_to")

    parent: Optional[ParentRef] = None
    if "parent" in value:
        raw_parent = value["parent"]
        if not isinstance(raw_parent, Mapping) or set(raw_parent) != {"iss", "jti", "token_hash"}:
            raise AuthorizationDetailsError("parent must have exactly iss, jti and token_hash")
        token_hash = raw_parent["token_hash"]
        if not isinstance(token_hash, str) or not _HEX_SHA256.match(token_hash):
            raise AuthorizationDetailsError("parent.token_hash must be 64 lowercase hex characters")
        parent = ParentRef(
            iss=_required_text(raw_parent["iss"], "parent.iss"),
            jti=_required_text(raw_parent["jti"], "parent.jti"),
            token_hash=token_hash,
        )
    if delegate is not None and parent is not None:
        raise AuthorizationDetailsError("a delegated child cannot itself carry delegation")

    approval_required = False
    approval_call_hash: Optional[str] = None
    if "approval" in value:
        approval = value["approval"]
        if not isinstance(approval, Mapping) or "required" not in approval or not set(approval) <= {"required", "call_hash"}:
            raise AuthorizationDetailsError("approval must have required and optionally call_hash")
        if approval["required"] is not True:
            raise AuthorizationDetailsError("approval.required must be true when approval is present")
        approval_required = True
        if "call_hash" in approval:
            call_hash = approval["call_hash"]
            if not isinstance(call_hash, str) or not _HEX_SHA256.match(call_hash):
                raise AuthorizationDetailsError("approval.call_hash must be 64 lowercase hex characters")
            approval_call_hash = call_hash

    return RarGrant(
        actions=actions,
        locations=locations,
        constraints=constraints,
        delegate=delegate,
        parent=parent,
        approval_required=approval_required,
        approval_call_hash=approval_call_hash,
        purpose=_optional_text(value.get("purpose"), "purpose") if "purpose" in value else None,
        accountable_owner=(
            _optional_text(value.get("accountable_owner"), "accountable_owner") if "accountable_owner" in value else None
        ),
        exclusions=_string_list(value["exclusions"], "exclusions", allow_empty=False) if "exclusions" in value else (),
    )


def _string_list(value: Any, name: str, *, allow_empty: bool) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)) or (not value and not allow_empty):
        raise AuthorizationDetailsError(f"{name} must be a non-empty array of strings")
    if any(not isinstance(item, str) or not item for item in value):
        raise AuthorizationDetailsError(f"{name} must contain only non-empty strings")
    if len(set(value)) != len(value):
        raise AuthorizationDetailsError(f"{name} must not contain duplicates")
    return tuple(value)


def _required_text(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value:
        raise AuthorizationDetailsError(f"{name} must be a non-empty string")
    return value


def _optional_text(value: Any, name: str) -> Optional[str]:
    if value is None:
        return None
    return _required_text(value, name)


def _count(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise AuthorizationDetailsError(f"{name} must be an integer >= 1")
    return value


def validate_ceiling(ceiling: RarGrant) -> RarGrant:
    """Reject objects that cannot serve as a standing ceiling.

    A ceiling is identity-level authority. Parent pointers and approval
    hashes describe one token or one call, so they have no meaning there.
    """
    if not isinstance(ceiling, RarGrant):
        raise TypeError("ceiling must be a RarGrant (see from_authorization_details)")
    if ceiling.parent is not None or ceiling.approval_call_hash is not None:
        raise AuthorizationDetailsError("a ceiling cannot carry parent or approval.call_hash")
    return ceiling


def assert_within_ceiling(claims: CapabilityClaims, ceiling: RarGrant) -> None:
    """Raise PolicyViolationError unless the token fits inside ``ceiling``.

    The rules are the attenuation rules of SPEC.md §12 applied to the
    issuer's registered ceiling instead of a parent token, so a leaked or
    misused signing key cannot mint authority its owner was never given.
    Since every call a token authorizes must already fit the token, a token
    inside the ceiling means every call it authorizes is inside the ceiling
    too: the verifier checks both scopes and accepts only if both allow.
    """
    iss = claims.iss
    if ceiling.locations and not capability_covered(claims.sub, ceiling.locations):
        raise PolicyViolationError(f"Audience '{claims.sub}' is outside the ceiling registered for '{iss}'")
    for capability in claims.capabilities:
        if not capability_covered(capability, ceiling.actions):
            raise PolicyViolationError(f"Capability '{capability}' is outside the ceiling registered for '{iss}'")
        if any(
            capability_covered(capability, [excluded]) or capability_covered(excluded, [capability])
            for excluded in ceiling.exclusions
        ):
            raise PolicyViolationError(f"Capability '{capability}' is excluded by the ceiling registered for '{iss}'")
    limits = ceiling.constraints
    token_limits = claims.constraints
    for name, token_limit, ceiling_limit in (
        ("max_calls", token_limits.max_calls, limits.max_calls),
        ("max_amount_usd", token_limits.max_amount_usd, limits.max_amount_usd),
        ("rate_limit_per_min", token_limits.rate_limit_per_min, limits.rate_limit_per_min),
    ):
        if limit_is_wider(token_limit, ceiling_limit):
            raise PolicyViolationError(f"{name} is outside the ceiling registered for '{iss}'")
    for key, expected in limits.allowed_params.items():
        if key not in token_limits.allowed_params or not strict_value_equal(token_limits.allowed_params[key], expected):
            raise PolicyViolationError(f"Token does not pin '{key}' as the ceiling registered for '{iss}' requires")
    if claims.dlg is not None and claims.dlg != ceiling.delegate:
        raise PolicyViolationError(f"Delegation to '{claims.dlg}' is outside the ceiling registered for '{iss}'")
