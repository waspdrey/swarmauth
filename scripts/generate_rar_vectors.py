"""Generate spec/test-vectors/rar-vectors.json: shared vectors for the OAuth
RAR profile (SPEC.md §14).

Every SDK checks itself against this one file:

- ``projection_cases``: a signed JCT (parse it; no verification needed) and
  the exact ``authorization_details`` object it projects to.
- ``parse_cases``: objects (or arrays) a parser must accept, with the object
  it must serialize back to, or reject with INVALID_AUTHORIZATION_DETAILS.
- ``amount_cases``: number -> decimal string, both directions.
- ``ceiling_cases``: a signed JCT, a ceiling object, and whether the token
  fits inside it (``within``) or is refused with POLICY_VIOLATION.

The signing key is the same non-secret seed as vectors.json
(``bytes(range(32))``); the delegate key is ``bytes(range(32, 64))``.
Every case is self-checked against the Python SDK before it is written.

    python scripts/generate_rar_vectors.py
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from swarmauth.crypto import KeyPair, b64url_encode
from swarmauth.exceptions import AuthorizationDetailsError, PolicyViolationError
from swarmauth.rar import (
    RAR_TYPE,
    assert_within_ceiling,
    format_amount,
    from_authorization_details,
    parse_amount,
    to_authorization_details,
)
from swarmauth.token import ALG, TOKEN_TYPE, CapabilityClaims, CapabilityToken, Constraints, _canonical_json, claims_wire_dict

REPO_ROOT = Path(__file__).resolve().parent.parent
OUT_PATH = REPO_ROOT / "spec" / "test-vectors" / "rar-vectors.json"

ROOT = KeyPair.from_private_bytes(bytes(range(32)))
DELEGATE = KeyPair.from_private_bytes(bytes(range(32, 64)))
IAT = 1_700_000_000
APPROVAL_HASH = "a" * 63 + "1"


def _token(keypair: KeyPair, claims: CapabilityClaims) -> str:
    header = {"alg": ALG, "typ": TOKEN_TYPE, "kid": keypair.public_key_id}
    header_b64 = b64url_encode(_canonical_json(header))
    payload_b64 = b64url_encode(_canonical_json(claims_wire_dict(claims)))
    signature = keypair.sign(f"{header_b64}.{payload_b64}".encode("ascii"))
    return f"{header_b64}.{payload_b64}.{b64url_encode(signature)}"


def _claims(**overrides: Any) -> CapabilityClaims:
    values: dict[str, Any] = {
        "iss": "agent:requester-01",
        "sub": "tool:process_payout",
        "capabilities": ["tool:process_payout"],
        "constraints": Constraints(),
        "iat": IAT,
        "exp": IAT + 30,
        "jti": "rar-vector-root",
    }
    values.update(overrides)
    return CapabilityClaims(**values)


def projection_cases() -> tuple[list[dict[str, Any]], dict[str, str]]:
    full = _token(
        ROOT,
        _claims(
            capabilities=["tool:process_payout", "tool:read_invoice"],
            constraints=Constraints(
                max_calls=1,
                max_amount_usd=1000.0,
                rate_limit_per_min=5,
                allowed_params={"destination_account": "acct_123", "memo": None, "priority": 2, "urgent": True},
            ),
        ),
    )
    parent = _token(
        ROOT,
        _claims(
            capabilities=["tool:*"],
            constraints=Constraints(max_calls=3, max_amount_usd=50.5, allowed_params={"destination_account": "acct_123"}),
            dlg="agent:worker-02",
            jti="rar-vector-parent",
        ),
    )
    child = _token(
        DELEGATE,
        _claims(
            iss="agent:worker-02",
            capabilities=["tool:process_payout"],
            constraints=Constraints(max_calls=1, max_amount_usd=0.00001, allowed_params={"destination_account": "acct_123"}),
            iat=IAT + 1,
            exp=IAT + 20,
            jti="rar-vector-child",
            prf=parent,
        ),
    )
    minimal = _token(ROOT, _claims(sub="tool:read_invoice", capabilities=["tool:read_invoice"], jti="rar-vector-min"))
    unicode_ = _token(
        ROOT,
        _claims(sub="tool:caf\u00e9", capabilities=["tool:caf\u00e9"], jti="rar-vector-unicode",
                constraints=Constraints(max_amount_usd=1e16)),
    )
    raw: list[dict[str, Any]] = [
        {"name": "minimal", "token": minimal, "options": {}},
        {"name": "all_constraints", "token": full, "options": {}},
        {"name": "delegable_parent", "token": parent, "options": {}},
        {"name": "delegated_child", "token": child, "options": {}},
        {"name": "approval_bound", "token": full, "options": {"approval_call_hash": APPROVAL_HASH}},
        {
            "name": "governance_fields",
            "token": minimal,
            "options": {
                "purpose": "Pay an approved supplier invoice",
                "accountable_owner": "role:finance-controller",
                "exclusions": ["tool:delete_invoice"],
            },
        },
        {"name": "unicode_and_large_amount", "token": unicode_, "options": {}},
    ]
    cases = []
    for case in raw:
        _header, claims, _input = CapabilityToken.parse(case["token"])
        expected = to_authorization_details(claims, **case["options"])
        assert from_authorization_details(expected).to_dict() == expected
        cases.append({**case, "expected": expected})
    return cases, {"full": full, "parent": parent, "child": child, "minimal": minimal}


def parse_cases() -> list[dict[str, Any]]:
    good = {
        "type": RAR_TYPE,
        "locations": ["tool:process_payout"],
        "actions": ["tool:process_payout"],
        "limits": {"max_calls": 1, "max_amount": {"currency": "USD", "amount": "25.5"}},
        "params": {"destination_account": "acct_123"},
    }
    other = {"type": "payment_initiation", "actions": ["initiate"], "locations": ["https://bank.example"]}
    valid: list[tuple[str, Any]] = [
        ("single_object", good),
        ("array_with_other_types", [other, good]),
        ("ceiling_without_locations", {"type": RAR_TYPE, "actions": ["tool:*"], "limits": {"rate_limit_per_min": 10}}),
        ("approval_required_without_hash", {"type": RAR_TYPE, "actions": ["tool:x"], "approval": {"required": True}}),
    ]
    invalid: list[tuple[str, Any]] = [
        ("wrong_type", {**good, "type": "urn:other"}),
        ("unknown_field", {**good, "identifier": "acct_123"}),
        ("missing_actions", {"type": RAR_TYPE, "locations": ["tool:x"]}),
        ("empty_actions", {**good, "actions": []}),
        ("duplicate_actions", {**good, "actions": ["tool:x", "tool:x"]}),
        ("non_string_action", {**good, "actions": [1]}),
        ("empty_locations", {**good, "locations": []}),
        ("unknown_limit", {**good, "limits": {"max_calls": 1, "max_tokens": 5}}),
        ("empty_limits", {**good, "limits": {}}),
        ("zero_max_calls", {**good, "limits": {"max_calls": 0}}),
        ("bool_max_calls", {**good, "limits": {"max_calls": True}}),
        ("float_max_calls", {**good, "limits": {"max_calls": 1.5}}),
        ("numeric_amount", {**good, "limits": {"max_amount": {"currency": "USD", "amount": 25.5}}}),
        ("exponent_amount", {**good, "limits": {"max_amount": {"currency": "USD", "amount": "1e3"}}}),
        ("negative_amount", {**good, "limits": {"max_amount": {"currency": "USD", "amount": "-1.0"}}}),
        ("padded_amount", {**good, "limits": {"max_amount": {"currency": "USD", "amount": "01.0"}}}),
        ("other_currency", {**good, "limits": {"max_amount": {"currency": "EUR", "amount": "1.0"}}}),
        ("amount_extra_field", {**good, "limits": {"max_amount": {"currency": "USD", "amount": "1.0", "x": 1}}}),
        ("empty_params", {**good, "params": {}}),
        ("params_not_object", {**good, "params": ["acct_123"]}),
        ("delegation_extra_field", {**good, "delegation": {"may_delegate_to": "agent:w", "depth": 2}}),
        ("parent_bad_hash", {**good, "parent": {"iss": "agent:a", "jti": "j", "token_hash": "ABC"}}),
        (
            "delegation_and_parent",
            {
                **good,
                "delegation": {"may_delegate_to": "agent:w"},
                "parent": {"iss": "agent:a", "jti": "j", "token_hash": "0" * 64},
            },
        ),
        ("approval_not_required", {**good, "approval": {"required": False}}),
        ("approval_bad_hash", {**good, "approval": {"required": True, "call_hash": "xyz"}}),
        ("empty_purpose", {**good, "purpose": ""}),
        ("empty_exclusions", {**good, "exclusions": []}),
        ("two_swarmauth_objects", [good, good]),
        ("no_swarmauth_object", [other]),
        ("array_entry_not_object", [good, "tool:x"]),
        ("not_an_object", "tool:x"),
    ]
    cases: list[dict[str, Any]] = []
    for name, value in valid:
        roundtrip = from_authorization_details(value).to_dict()
        cases.append({"name": name, "input": value, "valid": True, "roundtrip": roundtrip})
    for name, value in invalid:
        try:
            from_authorization_details(value)
        except AuthorizationDetailsError:
            pass
        else:  # pragma: no cover - generator self-check
            raise AssertionError(f"parse case {name} unexpectedly parsed")
        cases.append({"name": name, "input": value, "valid": False, "error_code": "INVALID_AUTHORIZATION_DETAILS"})
    return cases


def amount_cases() -> list[dict[str, Any]]:
    cases = []
    for value in (0.0, 1.0, 25.0, 25.5, 0.1, 1000.0, 0.00001, 123456789.125, 1e16, 1.5e-7, 9007199254740993.0):
        text = format_amount(value)
        assert parse_amount(text) == value
        cases.append({"value": value, "text": text})
    return cases


def ceiling_cases(tokens: dict[str, str]) -> list[dict[str, Any]]:
    base = {"type": RAR_TYPE, "actions": ["tool:*"]}
    raw: list[tuple[str, str, dict[str, Any], str]] = [
        ("wildcard_actions_any_audience", tokens["full"], base, "within"),
        ("exact_audience", tokens["full"], {**base, "locations": ["tool:process_payout"]}, "within"),
        ("wildcard_audience", tokens["full"], {**base, "locations": ["tool:*"]}, "within"),
        ("audience_outside", tokens["full"], {**base, "locations": ["tool:read_invoice"]}, "POLICY_VIOLATION"),
        ("capability_outside", tokens["full"], {**base, "actions": ["tool:process_payout"]}, "POLICY_VIOLATION"),
        ("excluded_capability", tokens["full"], {**base, "exclusions": ["tool:read_invoice"]}, "POLICY_VIOLATION"),
        ("excluded_by_overlap", tokens["parent"], {**base, "exclusions": ["tool:delete_invoice"], "delegation": {"may_delegate_to": "agent:worker-02"}}, "POLICY_VIOLATION"),
        ("max_calls_within", tokens["full"], {**base, "limits": {"max_calls": 1}}, "within"),
        ("max_calls_missing_on_token", tokens["minimal"], {**base, "limits": {"max_calls": 5}}, "POLICY_VIOLATION"),
        ("amount_over", tokens["full"], {**base, "limits": {"max_amount": {"currency": "USD", "amount": "999.99"}}}, "POLICY_VIOLATION"),
        ("amount_equal", tokens["full"], {**base, "limits": {"max_amount": {"currency": "USD", "amount": "1000.0"}}}, "within"),
        ("rate_over", tokens["full"], {**base, "limits": {"rate_limit_per_min": 4}}, "POLICY_VIOLATION"),
        ("pin_matches", tokens["full"], {**base, "params": {"destination_account": "acct_123"}}, "within"),
        ("pin_differs", tokens["full"], {**base, "params": {"destination_account": "acct_999"}}, "POLICY_VIOLATION"),
        ("pin_type_differs", tokens["full"], {**base, "params": {"urgent": 1}}, "POLICY_VIOLATION"),
        ("pin_missing_on_token", tokens["minimal"], {**base, "params": {"destination_account": "acct_123"}}, "POLICY_VIOLATION"),
        ("delegation_not_allowed", tokens["parent"], base, "POLICY_VIOLATION"),
        ("delegation_allowed", tokens["parent"], {**base, "delegation": {"may_delegate_to": "agent:worker-02"}}, "within"),
        ("delegation_to_other", tokens["parent"], {**base, "delegation": {"may_delegate_to": "agent:other"}}, "POLICY_VIOLATION"),
    ]
    cases = []
    for name, token, ceiling, expect in raw:
        _header, claims, _input = CapabilityToken.parse(token)
        grant = from_authorization_details(ceiling)
        try:
            assert_within_ceiling(claims, grant)
            outcome = "within"
        except PolicyViolationError:
            outcome = "POLICY_VIOLATION"
        assert outcome == expect, (name, outcome)
        cases.append({"name": name, "token": token, "ceiling": ceiling, "expect": expect})
    return cases


def main() -> None:
    projections, tokens = projection_cases()
    document = {
        "spec_version": "0.1.0-draft",
        "profile": "SPEC.md §14 OAuth RAR profile",
        "type": RAR_TYPE,
        "root_public_key_hex": ROOT.public_bytes.hex(),
        "delegate_public_key_hex": DELEGATE.public_bytes.hex(),
        "projection_cases": projections,
        "parse_cases": parse_cases(),
        "amount_cases": amount_cases(),
        "ceiling_cases": ceiling_cases(tokens),
    }
    OUT_PATH.write_text(json.dumps(document, indent=2, ensure_ascii=False, sort_keys=False) + "\n", encoding="utf-8")
    print(f"wrote {OUT_PATH.relative_to(REPO_ROOT)}")


if __name__ == "__main__":
    main()
