from __future__ import annotations

import time

import pytest

import swarmauth

APPROVED_CALL = {"vendor": "7", "amount": 25}


def _approved_envelope(
    amount_usd: float | None = None,
) -> tuple[swarmauth.AuthorizationEnvelope, swarmauth.ApprovalGatekeeper]:
    gate = swarmauth.ApprovalGatekeeper(secret=b"x" * 32, base_url="https://review.example.com")
    request = gate.request(
        action="send",
        capability="payment:send",
        subject="tool:payments",
        requester="agent:buyer",
        summary="Send to vendor 7",
        params=APPROVED_CALL,
        amount_usd=amount_usd,
    )
    token = gate.links(request)["approve"].split("token=", 1)[1]
    gate.resolve(token, approver="finance@example.com")
    now = int(time.time())
    claims = swarmauth.CapabilityClaims(
        iss="agent:buyer",
        sub="tool:payments",
        capabilities=["payment:send"],
        constraints=swarmauth.Constraints(max_calls=1, allowed_params=dict(APPROVED_CALL)),
        iat=now,
        exp=now + 30,
        jti="authorization-1",
    )
    return (
        swarmauth.AuthorizationEnvelope.from_claims(
            claims, approval_evidence=gate.evidence(request.request_id)
        ),
        gate,
    )


def test_final_consequence_checks_payload_version_identity_and_single_use() -> None:
    envelope, gate = _approved_envelope()
    evidence = swarmauth.ExecutionIdentityEvidence(
        format="test-tee",
        agent_id="agent:buyer",
        key_id="key-1",
        nonce="challenge-1",
        issued_at=int(time.time()),
        evidence={"quote": "opaque"},
    )
    verifier = swarmauth.CallbackIdentityVerifier(
        lambda item: {
            "agent_id": item.agent_id,
            "key_id": item.key_id,
            "environment": "confidential-vm",
        }
    )
    authorizer = swarmauth.FinalConsequenceAuthorizer(
        identity_verifier=verifier,
        approval_verifier=gate.verify_evidence,
    )
    decision = authorizer.authorize(
        envelope,
        capability="payment:send",
        target="tool:payments",
        payload={"vendor": "7", "amount": 25},
        challenge_nonce="challenge-1",
        identity_evidence=evidence,
        expected_resource_version="v4",
        actual_resource_version="v4",
        require_approval=True,
    )
    assert decision.execution_identity is not None
    assert decision.execution_identity.environment == "confidential-vm"

    with pytest.raises(swarmauth.ConstraintViolationError):
        authorizer.authorize(
            envelope,
            capability="payment:send",
            target="tool:payments",
            payload={"vendor": "7", "amount": 25},
            challenge_nonce="challenge-1",
            identity_evidence=evidence,
            require_approval=True,
        )


def test_descendant_revocation_cascades_from_parent() -> None:
    root_keys = swarmauth.KeyPair.generate()
    child_keys = swarmauth.KeyPair.generate()
    store = swarmauth.InMemoryDelegationRevocationStore()
    parent = swarmauth.TokenIssuer(root_keys).issue(
        iss="agent:root",
        sub="tool:x",
        capabilities=["tool:x"],
        dlg="agent:worker",
    )
    child = swarmauth.TokenIssuer(child_keys).attenuate(
        parent,
        iss="agent:worker",
        capabilities=["tool:x"],
        revocation_store=store,
    )
    _, parent_claims, _ = swarmauth.CapabilityToken.parse(parent)
    _, child_claims, _ = swarmauth.CapabilityToken.parse(child)
    store.revoke_tree(parent_claims.iss, parent_claims.jti, expires_at=parent_claims.exp)
    assert store.is_revoked(parent_claims.iss, parent_claims.jti)
    assert store.is_revoked(child_claims.iss, child_claims.jti)


def test_oauth_wimse_and_entra_adapters_map_only_validated_scopes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = int(time.time())
    monkeypatch.setattr("swarmauth.adapters.time.time", lambda: now)
    keys = swarmauth.KeyPair.generate()
    issuer = swarmauth.TokenIssuer(keys)

    oauth = swarmauth.OAuthDelegationAdapter(
        validate=lambda _: {
            "client_id": "agent:oauth",
            "sub": "user:1",
            "scope": "payments.send",
            "exp": now + 20,
        },
        token_issuer=issuer,
    )
    token = oauth.exchange(
        "validated-externally",
        target="tool:payments",
        scope_to_capability={"payments.send": "payment:send"},
    )
    _, claims, _ = swarmauth.CapabilityToken.parse(token)
    assert claims.iss == "agent:oauth"

    wimse = swarmauth.WIMSEClaimsAdapter(
        validate=lambda _: {
            "sub": "agent:wimse",
            "sponsor": "org:1",
            "scope": ["work.run"],
            "exp": now + 20,
        },
        token_issuer=issuer,
    )
    wimse_token = wimse.exchange(
        "assertion",
        target="tool:worker",
        scope_to_capability={"work.run": "work:run"},
    )
    assert swarmauth.CapabilityToken.parse(wimse_token)[1].iss == "agent:wimse"

    entra = swarmauth.EntraAgentAdapter(
        validate=lambda _: {
            "azp": "agent:entra",
            "sub": "user:1",
            "scp": "Mail.Read",
            "exp": now + 20,
        },
        token_issuer=issuer,
    )
    entra_token = entra.exchange(
        "entra-token",
        target="tool:mail",
        scope_to_capability={"Mail.Read": "mail:read"},
    )
    assert swarmauth.CapabilityToken.parse(entra_token)[1].capabilities == ["mail:read"]


def test_final_consequence_binds_approval_to_capability_target_and_requester() -> None:
    envelope, gate = _approved_envelope()
    mismatched = envelope.model_copy(
        update={"mandate": envelope.mandate.model_copy(update={"issuer": "agent:attacker"})}
    )
    authorizer = swarmauth.FinalConsequenceAuthorizer(approval_verifier=gate.verify_evidence)
    with pytest.raises(swarmauth.ConstraintViolationError, match="does not match"):
        authorizer.authorize(
            mismatched,
            capability="payment:send",
            target="tool:payments",
            payload={"vendor": "7"},
            require_approval=True,
        )


def test_final_consequence_enforces_exclusions_and_governance_context() -> None:
    envelope, gate = _approved_envelope()
    authorizer = swarmauth.FinalConsequenceAuthorizer(approval_verifier=gate.verify_evidence)
    with pytest.raises(swarmauth.ConstraintViolationError, match="purpose"):
        authorizer.authorize(
            envelope,
            capability="payment:send",
            target="tool:payments",
            payload={"vendor": "7"},
            require_governance=True,
        )

    governed = envelope.model_copy(
        update={
            "mandate": envelope.mandate.model_copy(
                update={
                    "purpose": "Pay an approved supplier invoice",
                    "accountable_owner": "role:finance-controller",
                    "exclusions": ["payment:send"],
                }
            )
        }
    )
    with pytest.raises(swarmauth.CapabilityViolationError, match="excluded"):
        authorizer.authorize(
            governed,
            capability="payment:send",
            target="tool:payments",
            payload={"vendor": "7"},
            require_governance=True,
        )


def test_final_consequence_checks_amount_and_hashes_before_consuming() -> None:
    envelope, gate = _approved_envelope(amount_usd=25)
    envelope = envelope.model_copy(
        update={"constraints": envelope.constraints.model_copy(update={"max_amount_usd": 25.0})}
    )
    authorizer = swarmauth.FinalConsequenceAuthorizer(approval_verifier=gate.verify_evidence)
    with pytest.raises(swarmauth.ConstraintViolationError, match="canonical JSON"):
        authorizer.authorize(
            envelope,
            capability="payment:send",
            target="tool:payments",
            payload={"vendor": "7", "amount": float("nan")},
            amount=10,
            require_approval=True,
        )
    with pytest.raises(swarmauth.ConstraintViolationError, match="ceiling"):
        authorizer.authorize(
            envelope,
            capability="payment:send",
            target="tool:payments",
            payload={"vendor": "7", "amount": 25},
            amount=30,
            require_approval=True,
        )
    decision = authorizer.authorize(
        envelope,
        capability="payment:send",
        target="tool:payments",
        payload={"vendor": "7", "amount": 25},
        amount=25,
        require_approval=True,
    )
    assert decision.authorization_id == "authorization-1"


def test_revoked_parent_cannot_mint_or_link_a_live_child() -> None:
    root_keys = swarmauth.KeyPair.generate()
    child_keys = swarmauth.KeyPair.generate()
    store = swarmauth.InMemoryDelegationRevocationStore()
    parent = swarmauth.TokenIssuer(root_keys).issue(
        iss="agent:root",
        sub="tool:x",
        capabilities=["tool:x"],
        dlg="agent:worker",
    )
    _, parent_claims, _ = swarmauth.CapabilityToken.parse(parent)
    store.revoke_tree(parent_claims.iss, parent_claims.jti, expires_at=parent_claims.exp)
    with pytest.raises(swarmauth.TokenRevokedError):
        swarmauth.TokenIssuer(child_keys).attenuate(
            parent,
            iss="agent:worker",
            capabilities=["tool:x"],
            revocation_store=store,
        )

    store.link(
        parent_iss=parent_claims.iss,
        parent_jti=parent_claims.jti,
        child_iss="agent:late",
        child_jti="late-child",
        child_expires_at=parent_claims.exp,
    )
    assert store.is_revoked("agent:late", "late-child")


def test_execution_identity_rejects_stale_and_future_evidence(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("swarmauth.identity.time.time", lambda: 1_000)
    verifier = swarmauth.CallbackIdentityVerifier(
        lambda item: {"agent_id": item.agent_id, "key_id": item.key_id},
        max_age_seconds=60,
        future_skew_seconds=5,
    )
    for issued_at in (939, 1_006):
        evidence = swarmauth.ExecutionIdentityEvidence(
            format="test",
            agent_id="agent:a",
            key_id="key:1",
            nonce="nonce",
            issued_at=issued_at,
            evidence={},
        )
        with pytest.raises(ValueError):
            verifier.verify(evidence, expected_nonce="nonce")
