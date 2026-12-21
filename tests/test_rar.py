"""OAuth RAR profile (SPEC.md §14): projection, parsing, issuer ceilings,
introspection, the inbound adapter and exact-call approvals."""
from __future__ import annotations

import io
import json
import sqlite3
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import pytest

import swarmauth
from swarmauth.control_plane_http import ControlPlaneHTTPApp
from swarmauth.rar import (
    RAR_TYPE,
    assert_within_ceiling,
    format_amount,
    from_authorization_details,
    parse_amount,
    to_authorization_details,
)
from swarmauth.registry import KeyRegistry
from swarmauth.token import CapabilityToken

VECTORS = json.loads(
    (Path(__file__).resolve().parent.parent / "spec" / "test-vectors" / "rar-vectors.json").read_text(encoding="utf-8")
)


# --- shared vectors -------------------------------------------------------


def test_vector_file_names_the_type() -> None:
    assert VECTORS["type"] == RAR_TYPE == swarmauth.RAR_TYPE


@pytest.mark.parametrize("case", VECTORS["projection_cases"], ids=lambda case: case["name"])
def test_projection_vectors(case: dict[str, Any]) -> None:
    _header, claims, _input = CapabilityToken.parse(case["token"])
    assert to_authorization_details(claims, **case["options"]) == case["expected"]
    assert from_authorization_details(case["expected"]).to_dict() == case["expected"]


@pytest.mark.parametrize("case", VECTORS["parse_cases"], ids=lambda case: case["name"])
def test_parse_vectors(case: dict[str, Any]) -> None:
    if case["valid"]:
        assert from_authorization_details(case["input"]).to_dict() == case["roundtrip"]
    else:
        with pytest.raises(swarmauth.AuthorizationDetailsError) as caught:
            from_authorization_details(case["input"])
        assert caught.value.code == case["error_code"]


@pytest.mark.parametrize("case", VECTORS["amount_cases"], ids=lambda case: case["text"])
def test_amount_vectors(case: dict[str, Any]) -> None:
    assert format_amount(case["value"]) == case["text"]
    assert parse_amount(case["text"]) == case["value"]


@pytest.mark.parametrize("case", VECTORS["ceiling_cases"], ids=lambda case: case["name"])
def test_ceiling_vectors(case: dict[str, Any]) -> None:
    _header, claims, _input = CapabilityToken.parse(case["token"])
    ceiling = from_authorization_details(case["ceiling"])
    if case["expect"] == "within":
        assert_within_ceiling(claims, ceiling)
    else:
        with pytest.raises(swarmauth.PolicyViolationError) as caught:
            assert_within_ceiling(claims, ceiling)
        assert caught.value.code == case["expect"]


def test_projection_is_not_a_signed_claim_change() -> None:
    keys = swarmauth.KeyPair.generate()
    token = CapabilityToken.issue(issuer_keypair=keys, iss="agent:a", sub="tool:x", capabilities=["tool:x"])
    claims = CapabilityToken.verify(token, issuer_public_key=keys.public_bytes)
    detail = to_authorization_details(claims)
    assert "iat" not in detail and "exp" not in detail and "jti" not in detail and "sub" not in detail
    assert token.split(".")[0] == CapabilityToken.issue(
        issuer_keypair=keys, iss="agent:a", sub="tool:x", capabilities=["tool:x"]
    ).split(".")[0]


# --- issuer ceiling (two-scope check) -------------------------------------


def _ceiling(**fields: Any) -> swarmauth.RarGrant:
    return from_authorization_details({"type": RAR_TYPE, **fields})


def test_ceiling_blocks_a_signing_key_that_mints_more_than_it_was_given() -> None:
    keys = swarmauth.KeyPair.generate()
    registry = KeyRegistry()
    registry.register(
        "agent:buyer",
        keys.public_bytes,
        ceiling=_ceiling(
            locations=["tool:payments"],
            actions=["payment:send"],
            limits={"max_amount": {"currency": "USD", "amount": "100.0"}},
        ),
    )
    inside = CapabilityToken.issue(
        issuer_keypair=keys,
        iss="agent:buyer",
        sub="tool:payments",
        capabilities=["payment:send"],
        constraints=swarmauth.Constraints(max_amount_usd=50.0),
    )
    assert CapabilityToken.verify(inside, key_registry=registry).iss == "agent:buyer"

    for capabilities, constraints, sub in (
        (["payment:*"], swarmauth.Constraints(max_amount_usd=50.0), "tool:payments"),
        (["payment:send"], swarmauth.Constraints(max_amount_usd=5000.0), "tool:payments"),
        (["payment:send"], swarmauth.Constraints(), "tool:payments"),
        (["payment:send"], swarmauth.Constraints(max_amount_usd=50.0), "tool:payroll"),
    ):
        token = CapabilityToken.issue(
            issuer_keypair=keys, iss="agent:buyer", sub=sub, capabilities=capabilities, constraints=constraints
        )
        with pytest.raises(swarmauth.PolicyViolationError):
            CapabilityToken.verify(token, key_registry=registry)


def test_ceiling_applies_to_parent_and_child_and_survives_rotation() -> None:
    root = swarmauth.KeyPair.generate()
    worker = swarmauth.KeyPair.generate()
    registry = KeyRegistry()
    registry.register("agent:root", root.public_bytes)
    registry.register_holder(
        "agent:worker", worker.public_bytes, ceiling=_ceiling(actions=["tool:read"], limits={"max_calls": 2})
    )
    parent = swarmauth.TokenIssuer(root).issue(
        iss="agent:root", sub="tool:docs", capabilities=["tool:*"], dlg="agent:worker"
    )
    good = swarmauth.TokenIssuer(worker).attenuate(
        parent, iss="agent:worker", capabilities=["tool:read"], constraints=swarmauth.Constraints(max_calls=1)
    )
    assert CapabilityToken.verify(good, key_registry=registry).iss == "agent:worker"
    wide = swarmauth.TokenIssuer(worker).attenuate(
        parent, iss="agent:worker", capabilities=["tool:write"], constraints=swarmauth.Constraints(max_calls=1)
    )
    with pytest.raises(swarmauth.PolicyViolationError):
        CapabilityToken.verify(wide, key_registry=registry)

    # A parent whose issuer's ceiling forbids delegation is refused too.
    registry.set_ceiling("agent:root", _ceiling(actions=["tool:*"]))
    with pytest.raises(swarmauth.PolicyViolationError, match="Delegation"):
        CapabilityToken.verify(good, key_registry=registry)
    registry.set_ceiling("agent:root", _ceiling(actions=["tool:*"], delegation={"may_delegate_to": "agent:worker"}))
    assert CapabilityToken.verify(good, key_registry=registry).iss == "agent:worker"

    # Rotating or re-registering a key without a ceiling keeps the ceiling.
    registry.register("agent:root", swarmauth.KeyPair.generate().public_bytes, rotate=True)
    registry.register("agent:root", root.public_bytes, rotate=True)
    assert registry.ceiling_for("agent:root") is not None
    registry.set_ceiling("agent:root", None)
    assert registry.ceiling_for("agent:root") is None
    registry.revoke_issuer("agent:worker")
    assert registry.ceiling_for("agent:worker") is None


def test_ceiling_cannot_carry_per_token_fields() -> None:
    registry = KeyRegistry()
    with pytest.raises(swarmauth.AuthorizationDetailsError):
        registry.set_ceiling(
            "agent:a", _ceiling(actions=["tool:x"], approval={"required": True, "call_hash": "0" * 64})
        )
    with pytest.raises(TypeError):
        registry.set_ceiling("agent:a", {"type": RAR_TYPE, "actions": ["tool:x"]})  # type: ignore[arg-type]


# --- introspection ---------------------------------------------------------


def _plane() -> tuple[swarmauth.ControlPlane, swarmauth.KeyPair]:
    keys = swarmauth.KeyPair.generate()
    plane = swarmauth.ControlPlane()
    plane.register_agent("agent:buyer", owner="team", public_key=keys.public_bytes)
    plane.introspection_issuer = "https://swarmauth.example.com"
    plane.revocation_store = swarmauth.InMemoryRevocationStore()
    return plane, keys


class _RevokesEverything:
    """Revocation store stub that answers revoked whatever its key shape."""

    def is_revoked(self, *_key: object) -> bool:
        return True


def test_introspection_returns_authorization_details_and_renames_claims() -> None:
    plane, keys = _plane()
    token = CapabilityToken.issue(
        issuer_keypair=keys,
        iss="agent:buyer",
        sub="tool:payments",
        capabilities=["payment:send"],
        constraints=swarmauth.Constraints(max_calls=1, allowed_params={"vendor": "7"}),
    )
    result = plane.introspect(token)
    _header, claims, _input = CapabilityToken.parse(token)
    assert result == {
        "active": True,
        "iss": "https://swarmauth.example.com",
        "client_id": "agent:buyer",
        "aud": "tool:payments",
        "iat": claims.iat,
        "exp": claims.exp,
        "jti": claims.jti,
        "token_type": "JCT",
        "authorization_details": [to_authorization_details(claims)],
    }
    assert "sub" not in result

    plane.revocation_store = _RevokesEverything()  # type: ignore[assignment]
    assert plane.introspect(token) == {"active": False}


def test_introspection_is_inactive_for_anything_that_would_not_verify() -> None:
    plane, keys = _plane()
    stranger = swarmauth.KeyPair.generate()
    forged = CapabilityToken.issue(issuer_keypair=stranger, iss="agent:buyer", sub="tool:x", capabilities=["tool:x"])
    delegable = CapabilityToken.issue(
        issuer_keypair=keys, iss="agent:buyer", sub="tool:x", capabilities=["tool:x"], dlg="agent:worker"
    )
    for token in (forged, delegable, "not-a-token", "", "é.é.é"):
        assert plane.introspect(token) == {"active": False}
    plane.registry.set_ceiling("agent:buyer", _ceiling(actions=["tool:read"]))
    narrow = CapabilityToken.issue(issuer_keypair=keys, iss="agent:buyer", sub="tool:x", capabilities=["tool:x"])
    assert plane.introspect(narrow) == {"active": False}


def _http(app: ControlPlaneHTTPApp, body: bytes, content_type: str) -> tuple[str, dict[str, str], Any]:
    environ = {
        "REQUEST_METHOD": "POST",
        "PATH_INFO": "/introspect",
        "QUERY_STRING": "",
        "CONTENT_TYPE": content_type,
        "CONTENT_LENGTH": str(len(body)),
        "wsgi.input": io.BytesIO(body),
    }
    captured: dict[str, Any] = {}

    def start_response(status: str, headers: list[tuple[str, str]]) -> None:
        captured["status"] = status
        captured["headers"] = dict(headers)

    response = b"".join(app(environ, start_response))
    return captured["status"], captured["headers"], json.loads(response)


def test_http_introspection_requires_the_introspector_role() -> None:
    plane, keys = _plane()
    token = CapabilityToken.issue(issuer_keypair=keys, iss="agent:buyer", sub="tool:x", capabilities=["tool:x"])
    gateway = swarmauth.Principal.from_roles("gateway", "tenant-a", ["introspector"])
    app = ControlPlaneHTTPApp(lambda _headers: gateway, lambda _tenant: plane)
    status, headers, result = _http(app, urlencode({"token": token}).encode(), "application/x-www-form-urlencoded")
    assert status == "200 OK" and result["active"] is True
    assert headers["Cache-Control"] == "no-store"
    status, _headers, result = _http(app, json.dumps({"token": token}).encode(), "application/json")
    assert status == "200 OK" and result["client_id"] == "agent:buyer"
    status, _headers, _result = _http(app, b"", "application/x-www-form-urlencoded")
    assert status == "400 Bad Request"

    viewer = swarmauth.Principal.from_roles("viewer", "tenant-a", ["viewer"])
    app = ControlPlaneHTTPApp(lambda _headers: viewer, lambda _tenant: plane)
    status, _headers, _result = _http(app, urlencode({"token": token}).encode(), "application/x-www-form-urlencoded")
    assert status == "403 Forbidden"


# --- inbound OAuth adapter ---------------------------------------------------


def _adapter(claims: dict[str, Any]) -> tuple[swarmauth.OAuthDelegationAdapter, int]:
    now = int(time.time())
    base = {"client_id": "agent:oauth", "sub": "user:1", "exp": now + 20}
    issuer = swarmauth.TokenIssuer(swarmauth.KeyPair.generate())
    return swarmauth.OAuthDelegationAdapter(validate=lambda _: {**base, **claims}, token_issuer=issuer), now


PAYMENT_DETAIL = {
    "type": RAR_TYPE,
    "locations": ["tool:payments"],
    "actions": ["payment:send"],
    "limits": {"max_calls": 1, "max_amount": {"currency": "USD", "amount": "25.0"}},
    "params": {"vendor": "7"},
}


def test_adapter_reads_authorization_details_and_applies_its_limits() -> None:
    other = {"type": "payment_initiation", "actions": ["initiate"]}
    adapter, _now = _adapter({"authorization_details": [other, PAYMENT_DETAIL]})
    token = adapter.exchange("credential", target="tool:payments")
    _header, claims, _input = CapabilityToken.parse(token)
    assert claims.capabilities == ["payment:send"]
    assert claims.constraints.max_calls == 1
    assert claims.constraints.max_amount_usd == 25.0
    assert claims.constraints.allowed_params == {"vendor": "7"}

    narrower = adapter.exchange(
        "credential",
        target="tool:payments",
        constraints=swarmauth.Constraints(max_calls=1, max_amount_usd=10.0, allowed_params={"vendor": "7"}),
    )
    assert CapabilityToken.parse(narrower)[1].constraints.max_amount_usd == 10.0
    with pytest.raises(ValueError, match="max_amount_usd"):
        adapter.exchange(
            "credential",
            target="tool:payments",
            constraints=swarmauth.Constraints(max_calls=1, max_amount_usd=99.0, allowed_params={"vendor": "7"}),
        )
    with pytest.raises(ValueError, match="pinned"):
        adapter.exchange(
            "credential", target="tool:payments", constraints=swarmauth.Constraints(max_calls=1, max_amount_usd=10.0)
        )

    ceiling = adapter.ceiling("credential")
    assert ceiling is not None and ceiling.to_dict() == PAYMENT_DETAIL


def test_adapter_combines_scope_and_details_and_ignores_details_for_other_targets() -> None:
    adapter, _now = _adapter({"scope": "mail.read", "authorization_details": [PAYMENT_DETAIL]})
    token = adapter.exchange(
        "credential", target="tool:payments", scope_to_capability={"mail.read": "mail:read"}
    )
    claims = CapabilityToken.parse(token)[1]
    assert claims.capabilities == ["mail:read", "payment:send"]
    assert claims.constraints.max_calls == 1  # the details' limits bound the whole token

    elsewhere = adapter.exchange("credential", target="tool:mail", scope_to_capability={"mail.read": "mail:read"})
    assert CapabilityToken.parse(elsewhere)[1].capabilities == ["mail:read"]
    assert CapabilityToken.parse(elsewhere)[1].constraints.max_calls is None
    with pytest.raises(ValueError, match="no mapped"):
        adapter.exchange("credential", target="tool:other")

    bad, _now = _adapter({"authorization_details": [{**PAYMENT_DETAIL, "limits": {"max_calls": 0}}]})
    with pytest.raises(swarmauth.AuthorizationDetailsError):
        bad.exchange("credential", target="tool:payments")


# --- exact-call approvals ------------------------------------------------------


def _approval_envelope(
    *, params: dict[str, Any] | None, pins: dict[str, Any], amount: float | None = None, max_amount: float | None = None
) -> tuple[swarmauth.AuthorizationEnvelope, swarmauth.ApprovalGatekeeper, str]:
    gate = swarmauth.ApprovalGatekeeper(secret=b"k" * 32, base_url="https://review.example.com")
    request = gate.request(
        action="payout",
        capability="payment:send",
        subject="tool:payments",
        requester="agent:buyer",
        summary="Pay vendor 7 $25",
        params=params,
        amount_usd=amount,
    )
    gate.resolve(gate.links(request)["approve"].split("token=", 1)[1], approver="finance@example.com")
    now = int(time.time())
    claims = swarmauth.CapabilityClaims(
        iss="agent:buyer",
        sub="tool:payments",
        capabilities=["payment:send"],
        constraints=swarmauth.Constraints(max_calls=1, max_amount_usd=max_amount, allowed_params=pins),
        iat=now,
        exp=now + 30,
        jti=f"auth-{request.request_id}",
    )
    evidence = gate.evidence(request.request_id)
    return swarmauth.AuthorizationEnvelope.from_claims(claims, approval_evidence=evidence), gate, request.request_id


def test_approval_binds_the_exact_call() -> None:
    call = {"vendor": "7", "account": "acct_123"}
    envelope, gate, _rid = _approval_envelope(params=call, pins=dict(call), amount=25.0, max_amount=25.0)
    evidence = envelope.approval_evidence
    assert evidence is not None and evidence.version == "1.1"
    assert evidence.call_hash == swarmauth.call_hash(
        capability="payment:send", target="tool:payments", params=call, amount_usd=25
    )
    authorizer = swarmauth.FinalConsequenceAuthorizer(approval_verifier=gate.verify_evidence)
    with pytest.raises(swarmauth.ConstraintViolationError, match="differs") as caught:
        authorizer.authorize(
            envelope, capability="payment:send", target="tool:payments", payload=call, amount=20.0, require_approval=True
        )
    assert caught.value.constraint == "approval_call_hash"
    decision = authorizer.authorize(
        envelope, capability="payment:send", target="tool:payments", payload=call, amount=25.0, require_approval=True
    )
    assert decision.capability == "payment:send"

    # A token that does not pin an approved parameter is refused even when the hash matches.
    loose, gate, _rid = _approval_envelope(params={"vendor": "7", "memo": "x"}, pins={"vendor": "7"})
    authorizer = swarmauth.FinalConsequenceAuthorizer(approval_verifier=gate.verify_evidence)
    with pytest.raises(swarmauth.ConstraintViolationError, match="pin every approved parameter"):
        authorizer.authorize(
            loose,
            capability="payment:send",
            target="tool:payments",
            payload={"vendor": "7", "memo": "x"},
            require_approval=True,
        )


def test_unbound_approvals_stay_readable_but_are_refused_by_default() -> None:
    envelope, gate, request_id = _approval_envelope(params=None, pins={"vendor": "7"})
    evidence = envelope.approval_evidence
    assert evidence is not None and evidence.version == "1.0" and evidence.call_hash is None
    assert "call_hash" not in evidence.as_dict()
    assert "call_hash" not in envelope.to_aae()["APPROVAL_EVIDENCE"]
    assert gate.verify_evidence(swarmauth.ApprovalEvidence.model_validate(evidence.as_dict()))
    assert swarmauth.AuthorizationEnvelope.from_aae(envelope.to_aae()).digest() == envelope.digest()

    strict = swarmauth.FinalConsequenceAuthorizer(approval_verifier=gate.verify_evidence)
    with pytest.raises(swarmauth.ConstraintViolationError, match="exact call"):
        strict.authorize(
            envelope, capability="payment:send", target="tool:payments", payload={"vendor": "7"}, require_approval=True
        )
    legacy = swarmauth.FinalConsequenceAuthorizer(approval_verifier=gate.verify_evidence, allow_unbound_approvals=True)
    assert legacy.authorize(
        envelope, capability="payment:send", target="tool:payments", payload={"vendor": "7"}, require_approval=True
    ).authorization_id.startswith("auth-")
    assert gate.evidence(request_id) == evidence


def test_evidence_versions_must_match_call_hash_presence() -> None:
    envelope, _gate, _rid = _approval_envelope(params={"vendor": "7"}, pins={"vendor": "7"})
    assert envelope.approval_evidence is not None
    wire = envelope.approval_evidence.as_dict()
    with pytest.raises(ValueError):
        swarmauth.ApprovalEvidence.model_validate({**wire, "version": "1.0"})
    without = {key: value for key, value in wire.items() if key != "call_hash"}
    with pytest.raises(ValueError):
        swarmauth.ApprovalEvidence.model_validate(without)


def test_call_hash_projects_into_authorization_details() -> None:
    envelope, _gate, _rid = _approval_envelope(params={"vendor": "7"}, pins={"vendor": "7"})
    evidence = envelope.approval_evidence
    assert evidence is not None and evidence.call_hash is not None
    claims = swarmauth.CapabilityClaims(
        iss="agent:buyer",
        sub="tool:payments",
        capabilities=["payment:send"],
        constraints=swarmauth.Constraints(max_calls=1, allowed_params={"vendor": "7"}),
        iat=1,
        exp=10,
        jti="j",
    )
    detail = to_authorization_details(claims, approval_call_hash=evidence.call_hash)
    assert detail["approval"] == {"required": True, "call_hash": evidence.call_hash}


def test_sqlite_approval_store_adds_call_hash_to_an_existing_database(tmp_path: Path) -> None:
    path = str(tmp_path / "approvals.db")
    legacy = sqlite3.connect(path)
    legacy.execute(
        """CREATE TABLE approval_requests (
            request_id TEXT PRIMARY KEY, action TEXT NOT NULL, capability TEXT NOT NULL,
            subject TEXT NOT NULL, requester TEXT NOT NULL, summary TEXT NOT NULL,
            expires_at INTEGER NOT NULL, status TEXT NOT NULL, approver TEXT, decided_at INTEGER
        )"""
    )
    legacy.execute(
        "INSERT INTO approval_requests VALUES ('old', 'a', 'c', 's', 'r', 'sum', 99999999999, 'pending', NULL, NULL)"
    )
    legacy.commit()
    legacy.close()

    store = swarmauth.SQLiteApprovalStore(path)
    old = store.get("old")
    assert old is not None and old.call_hash is None
    gate = swarmauth.ApprovalGatekeeper(secret=b"k" * 32, store=store, base_url="https://review.example.com")
    bound = gate.request(
        action="a", capability="c", subject="s", requester="r", summary="sum", params={"vendor": "7"}
    )
    reloaded = store.get(bound.request_id)
    assert reloaded is not None and reloaded.call_hash == bound.call_hash is not None
    store.close()


def test_published_schema_matches_the_spec_copy() -> None:
    root = Path(__file__).resolve().parent.parent
    spec_copy = (root / "spec" / "rar" / "capability-v1.schema.json").read_text(encoding="utf-8")
    site_copy = (root / "docs" / "rar" / "capability" / "v1" / "schema.json").read_text(encoding="utf-8")
    assert spec_copy == site_copy
    assert json.loads(spec_copy)["properties"]["type"]["const"] == RAR_TYPE
