import time

import pytest
from pydantic import ValidationError

from swarmauth.crypto import KeyPair
from swarmauth.exceptions import TokenRevokedError
from swarmauth.middleware import guard, verify_and_check
from swarmauth.revocation import InMemoryDelegationRevocationStore, InMemoryRevocationStore, token_key
from swarmauth.token import CapabilityClaims, CapabilityToken


def test_in_memory_store_reports_unrevoked_token_as_not_revoked():
    store = InMemoryRevocationStore()
    assert store.is_revoked("agent:test", "jti-1") is False


def test_in_memory_store_revokes_until_expiry():
    store = InMemoryRevocationStore()
    store.revoke("agent:test", "jti-1", expires_at=int(time.time()) + 60)
    assert store.is_revoked("agent:test", "jti-1") is True


def test_in_memory_store_treats_already_expired_revocation_as_a_no_op():
    store = InMemoryRevocationStore()
    store.revoke("agent:test", "jti-1", expires_at=int(time.time()) - 5)
    assert store.is_revoked("agent:test", "jti-1") is False


def test_in_memory_store_forgets_a_revocation_once_its_expiry_and_leeway_pass(monkeypatch):
    import swarmauth.revocation as revocation_mod

    clock = [1_000_000.0]
    monkeypatch.setattr(revocation_mod.time, "time", lambda: clock[0])
    store = InMemoryRevocationStore()
    store.revoke("agent:test", "jti-1", expires_at=1_000_010)
    clock[0] = 1_000_012.9  # a verifier with 2s leeway can still accept the token
    assert store.is_revoked("agent:test", "jti-1") is True
    clock[0] = 1_000_013.0
    assert store.is_revoked("agent:test", "jti-1") is False


def test_in_memory_store_purges_every_expired_entry(monkeypatch):
    store = InMemoryRevocationStore()
    store.revoke("agent:test", "jti-1", expires_at=int(time.time()) + 30)
    store.revoke("agent:test", "jti-2", expires_at=int(time.time()) + 30)
    later = time.time() + 60
    monkeypatch.setattr("swarmauth.revocation.time.time", lambda: later)
    assert store.is_revoked("agent:test", "jti-1") is False
    assert store._revoked == {}


def test_verify_rejects_a_revoked_token():
    kp = KeyPair.generate()
    token = CapabilityToken.issue(issuer_keypair=kp, iss="a", sub="b", capabilities=["x"])
    _, claims, _ = CapabilityToken.parse(token)

    store = InMemoryRevocationStore()
    store.revoke(claims.iss, claims.jti, expires_at=claims.exp)

    with pytest.raises(TokenRevokedError):
        CapabilityToken.verify(token, issuer_public_key=kp.public_bytes, revocation_store=store)


def test_verify_accepts_a_token_whose_jti_was_never_revoked():
    kp = KeyPair.generate()
    token = CapabilityToken.issue(issuer_keypair=kp, iss="a", sub="b", capabilities=["x"])

    store = InMemoryRevocationStore()
    claims = CapabilityToken.verify(token, issuer_public_key=kp.public_bytes, revocation_store=store)
    assert claims.capabilities == ["x"]


def test_verify_accepts_a_different_tokens_jti_even_when_one_is_revoked():
    kp = KeyPair.generate()
    revoked_token = CapabilityToken.issue(issuer_keypair=kp, iss="a", sub="b", capabilities=["x"])
    other_token = CapabilityToken.issue(issuer_keypair=kp, iss="a", sub="b", capabilities=["x"])
    _, revoked_claims, _ = CapabilityToken.parse(revoked_token)

    store = InMemoryRevocationStore()
    store.revoke(revoked_claims.iss, revoked_claims.jti, expires_at=revoked_claims.exp)

    CapabilityToken.verify(other_token, issuer_public_key=kp.public_bytes, revocation_store=store)


def test_verify_and_check_rejects_a_revoked_token():
    kp = KeyPair.generate()
    token = CapabilityToken.issue(issuer_keypair=kp, iss="a", sub="tool:b", capabilities=["tool:b"])
    _, claims, _ = CapabilityToken.parse(token)

    store = InMemoryRevocationStore()
    store.revoke(claims.iss, claims.jti, expires_at=claims.exp)

    with pytest.raises(TokenRevokedError):
        verify_and_check(
            token,
            issuer_public_key=kp.public_bytes,
            revocation_store=store,
            required_capability="tool:b",
        )


def test_guard_decorator_rejects_a_revoked_token_before_tool_execution():
    kp = KeyPair.generate()
    issuer_public_key = kp.public_bytes
    token = CapabilityToken.issue(issuer_keypair=kp, iss="a", sub="tool:process_payout", capabilities=["tool:process_payout"])
    _, claims, _ = CapabilityToken.parse(token)

    store = InMemoryRevocationStore()
    store.revoke(claims.iss, claims.jti, expires_at=claims.exp)
    executed = False

    @guard("tool:process_payout", issuer_public_key=issuer_public_key, revocation_store=store)
    def process_payout(destination_account):
        nonlocal executed
        executed = True
        return "executed"

    with pytest.raises(TokenRevokedError):
        process_payout(destination_account="acct_1", token=token)
    assert executed is False


def test_guard_decorator_without_a_revocation_store_ignores_revocation():
    # revocation_store is opt-in; a verifier that never passes one behaves
    # exactly as before this feature existed.
    kp = KeyPair.generate()
    token = CapabilityToken.issue(issuer_keypair=kp, iss="a", sub="tool:process_payout", capabilities=["tool:process_payout"])

    @guard("tool:process_payout", issuer_public_key=kp.public_bytes)
    def process_payout(destination_account):
        return "executed"

    assert process_payout(destination_account="acct_1", token=token) == "executed"


def test_verify_checks_revocation_only_after_signature_and_expiry():
    kp = KeyPair.generate()
    token = CapabilityToken.issue(issuer_keypair=kp, iss="a", sub="b", capabilities=["x"], ttl_seconds=1)
    time.sleep(3.5)

    store = InMemoryRevocationStore()
    from swarmauth.exceptions import TokenExpiredError

    with pytest.raises(TokenExpiredError):
        CapabilityToken.verify(token, issuer_public_key=kp.public_bytes, revocation_store=store, leeway_seconds=1)


def test_revocations_are_bound_to_the_issuer():
    """A delegate picks its child's jti, so it can copy another grant's.
    Revoking that child, or the delegate's tree, must not revoke the other
    grant's token."""
    store = InMemoryDelegationRevocationStore()
    exp = int(time.time()) + 30
    store.link(
        parent_iss="agent:root", parent_jti="mallory-grant",
        child_iss="agent:mallory", child_jti="victim-jti", child_expires_at=exp,
    )
    store.revoke("agent:mallory", "victim-jti", expires_at=exp)
    store.revoke_tree("agent:root", "mallory-grant", expires_at=exp)
    assert store.is_revoked("agent:mallory", "victim-jti") is True
    assert store.is_revoked("agent:root", "victim-jti") is False


def test_token_keys_cannot_be_forged_by_shifting_the_separator():
    assert token_key("a", "b:c") != token_key("a:b", "c")


def test_token_keys_count_utf8_bytes_like_every_sdk():
    # 12 code points, 13 UTF-16 units, 16 UTF-8 bytes: the spec fixes bytes.
    assert token_key("agent:café-🐝", "j1") == "16:agent:café-🐝:j1"
    assert token_key("agent:a", "j1") == "7:agent:a:j1"


def test_claims_refuse_an_empty_issuer_or_subject():
    now = int(time.time())
    for field in ("iss", "sub"):
        fields = {"iss": "agent:a", "sub": "tool:b", "capabilities": ["tool:b"], "iat": now, "exp": now + 10}
        fields[field] = ""
        with pytest.raises(ValidationError):
            CapabilityClaims(**fields)


def test_old_jti_only_calls_fail_loudly():
    store = InMemoryDelegationRevocationStore()
    with pytest.raises(TypeError):
        store.revoke("jti-1", expires_at=int(time.time()) + 30)  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        store.link("parent", "child", child_expires_at=int(time.time()) + 30)  # type: ignore[misc]
    with pytest.raises(TypeError):
        store.is_revoked("", "jti-1")


def test_verifier_leeway_cannot_outlast_revocation_retention():
    from swarmauth import MAX_LEEWAY_SECONDS
    from swarmauth.revocation import REVOCATION_RETENTION_SECONDS

    assert REVOCATION_RETENTION_SECONDS == MAX_LEEWAY_SECONDS + 1
    keys = KeyPair.generate()
    token = CapabilityToken.issue(
        issuer_keypair=keys, iss="agent:a", sub="tool:b", capabilities=["tool:b"], ttl_seconds=10
    )
    for leeway in (-1, MAX_LEEWAY_SECONDS + 1, 10, True):
        with pytest.raises(ValueError):
            CapabilityToken.verify(token, issuer_public_key=keys.public_bytes, leeway_seconds=leeway)
    CapabilityToken.verify(token, issuer_public_key=keys.public_bytes, leeway_seconds=MAX_LEEWAY_SECONDS)
