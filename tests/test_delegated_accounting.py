"""Delegated usage accounting and fail-closed execution boundaries.

A delegate holding a parent token with `dlg` can mint any number of narrower
children. Each child has its own `jti`, so a tracker keyed only by the
child's `jti` would let N siblings spend N times the parent's allowance.
These tests pin the fix: the parent's stateful limits are charged together
with the child's, atomically.
"""
from __future__ import annotations

import pytest

from swarmauth.crypto import KeyPair
from swarmauth.exceptions import ConstraintViolationError, DelegationError, MalformedTokenError
from swarmauth.middleware import TokenIssuer, UsageTracker, guard, usage_key, verify_and_check
from swarmauth.registry import KeyRegistry
from swarmauth.token import CapabilityToken, Constraints

ROOT = "agent:root"
WORKER = "agent:worker"
TOOL = "tool:process_payout"


def _delegation(parent_constraints: Constraints):
    root = KeyPair.generate()
    worker = KeyPair.generate()
    registry = KeyRegistry()
    registry.register(ROOT, root.public_bytes)
    registry.register_holder(WORKER, worker.public_bytes)
    parent = TokenIssuer(root).issue(
        iss=ROOT, sub=TOOL, capabilities=[TOOL], constraints=parent_constraints, ttl_seconds=30, dlg=WORKER
    )

    def child(constraints: Constraints) -> str:
        return TokenIssuer(worker).attenuate(parent, iss=WORKER, capabilities=[TOOL], constraints=constraints)

    return registry, child


def _call(token: str, registry: KeyRegistry, tracker: UsageTracker, *, amount=None):
    return verify_and_check(
        token, key_registry=registry, audience=TOOL, required_capability=TOOL, tracker=tracker, amount=amount
    )


def test_siblings_share_the_parent_call_allowance():
    registry, child = _delegation(Constraints(max_calls=1))
    tracker = UsageTracker()
    _call(child(Constraints(max_calls=1)), registry, tracker)
    with pytest.raises(ConstraintViolationError) as exc:
        _call(child(Constraints(max_calls=1)), registry, tracker)
    assert exc.value.constraint == "max_calls"


def test_siblings_share_the_parent_budget():
    registry, child = _delegation(Constraints(max_amount_usd=100.0))
    tracker = UsageTracker()
    _call(child(Constraints(max_amount_usd=100.0)), registry, tracker, amount=70.0)
    with pytest.raises(ConstraintViolationError) as exc:
        _call(child(Constraints(max_amount_usd=100.0)), registry, tracker, amount=70.0)
    assert exc.value.constraint == "max_amount_usd"
    _call(child(Constraints(max_amount_usd=100.0)), registry, tracker, amount=30.0)


def test_siblings_share_the_parent_rate_limit():
    registry, child = _delegation(Constraints(rate_limit_per_min=2))
    tracker = UsageTracker()
    _call(child(Constraints(rate_limit_per_min=2)), registry, tracker)
    _call(child(Constraints(rate_limit_per_min=2)), registry, tracker)
    with pytest.raises(ConstraintViolationError):
        _call(child(Constraints(rate_limit_per_min=2)), registry, tracker)


def test_a_denied_child_does_not_consume_the_parent_allowance():
    registry, child = _delegation(Constraints(max_calls=2))
    tracker = UsageTracker()
    first = child(Constraints(max_calls=1))
    _call(first, registry, tracker)
    with pytest.raises(ConstraintViolationError):
        _call(first, registry, tracker)  # child exhausted; parent must not be charged
    _call(child(Constraints(max_calls=1)), registry, tracker)  # parent's second call still available
    with pytest.raises(ConstraintViolationError):
        _call(child(Constraints(max_calls=1)), registry, tracker)


def test_parent_limits_apply_even_when_the_child_declares_none_of_its_own():
    registry, child = _delegation(Constraints(max_calls=1))
    tracker = UsageTracker()
    with pytest.raises(DelegationError):
        # A child with no limit would widen max_calls: attenuation refuses it.
        child(Constraints())
    _call(child(Constraints(max_calls=1)), registry, tracker)


def test_parent_limits_require_a_tracker():
    registry, child = _delegation(Constraints(max_calls=1))
    with pytest.raises(ConstraintViolationError):
        verify_and_check(child(Constraints(max_calls=1)), key_registry=registry, audience=TOOL)


def test_a_tracker_without_chain_support_is_refused_for_parent_limits():
    class LegacyTracker:
        def check_and_record(self, claims, *, amount=0.0):
            pass

    registry, child = _delegation(Constraints(max_calls=1))
    with pytest.raises(ConstraintViolationError):
        verify_and_check(
            child(Constraints(max_calls=1)), key_registry=registry, audience=TOOL, tracker=LegacyTracker()
        )


def test_chain_rejects_duplicate_token_ids():
    kp = KeyPair.generate()
    token = CapabilityToken.issue(issuer_keypair=kp, iss="a", sub="tool:b", capabilities=["tool:b"])
    claims = CapabilityToken.verify(token, issuer_public_key=kp.public_bytes)
    with pytest.raises(ConstraintViolationError):
        UsageTracker().check_and_record_chain([claims, claims])


def _single(constraints: Constraints):
    kp = KeyPair.generate()
    token = TokenIssuer(kp).issue(iss="agent:a", sub=TOOL, capabilities=[TOOL], constraints=constraints)
    return kp, token


def test_budgeted_token_without_an_amount_fails_closed():
    kp, token = _single(Constraints(max_amount_usd=10.0))
    with pytest.raises(ConstraintViolationError) as exc:
        verify_and_check(token, issuer_public_key=kp.public_bytes, required_capability=TOOL, tracker=UsageTracker())
    assert exc.value.constraint == "max_amount_usd"


def test_guard_without_amount_kwarg_refuses_a_budgeted_token():
    kp, token = _single(Constraints(max_amount_usd=10.0))
    ran = []

    @guard(TOOL, issuer_public_key=kp.public_bytes, tracker=UsageTracker())
    def process_payout(destination_account):
        ran.append(destination_account)

    with pytest.raises(ConstraintViolationError):
        process_payout(destination_account="acct_1", token=token)
    assert ran == []


def test_pinned_params_without_params_fail_closed():
    kp, token = _single(Constraints(allowed_params={"destination_account": "acct_1"}))
    with pytest.raises(ConstraintViolationError) as exc:
        verify_and_check(token, issuer_public_key=kp.public_bytes, required_capability=TOOL)
    assert exc.value.constraint == "allowed_params"


@pytest.mark.parametrize("amount", [True, False])
def test_boolean_amounts_are_rejected(amount):
    kp, token = _single(Constraints(max_amount_usd=10.0))
    with pytest.raises(ConstraintViolationError):
        verify_and_check(
            token, issuer_public_key=kp.public_bytes, required_capability=TOOL, tracker=UsageTracker(), amount=amount
        )


@pytest.mark.parametrize("bad", ["*", "=", "!"])
def test_non_base64url_signature_is_malformed(bad):
    kp, token = _single(Constraints())
    head, payload, signature = token.split(".")
    with pytest.raises(MalformedTokenError):
        CapabilityToken.verify(f"{head}.{payload}.{signature[:-1]}{bad}", issuer_public_key=kp.public_bytes)


def test_padded_segment_is_malformed():
    kp, token = _single(Constraints())
    head, payload, signature = token.split(".")
    with pytest.raises(MalformedTokenError):
        CapabilityToken.verify(f"{head}.{payload}==.{signature}", issuer_public_key=kp.public_bytes)


def test_untracked_rate_history_is_not_kept_for_tokens_without_a_rate_limit():
    kp, token = _single(Constraints(max_calls=5))
    tracker = UsageTracker()
    for _ in range(3):
        verify_and_check(token, issuer_public_key=kp.public_bytes, required_capability=TOOL, tracker=tracker)
    claims = CapabilityToken.parse(token)[1]
    assert tracker._usage[usage_key(claims)].call_timestamps == []
    assert tracker._usage[usage_key(claims)].call_count == 3


def test_revocation_holds_inside_the_verifier_leeway(monkeypatch):
    import swarmauth.revocation as revocation_mod
    import swarmauth.token as token_mod
    from swarmauth.exceptions import TokenRevokedError
    from swarmauth.revocation import InMemoryRevocationStore

    kp, token = _single(Constraints())
    claims = CapabilityToken.parse(token)[1]
    store = InMemoryRevocationStore()
    store.revoke(claims.iss, claims.jti, expires_at=claims.exp)
    after_exp = claims.exp + 2
    monkeypatch.setattr(revocation_mod.time, "time", lambda: after_exp)
    monkeypatch.setattr(token_mod.time, "time", lambda: after_exp)
    with pytest.raises(TokenRevokedError):
        CapabilityToken.verify(token, issuer_public_key=kp.public_bytes, revocation_store=store)


def test_a_subclass_that_only_overrides_check_and_record_is_refused_for_parent_limits():
    class SharedOnlyForSingleTokens(UsageTracker):
        def check_and_record(self, claims, *, amount=0.0):  # pretend this one is shared storage
            super().check_and_record(claims, amount=amount)

    registry, child = _delegation(Constraints(max_calls=1))
    with pytest.raises(ConstraintViolationError):
        verify_and_check(
            child(Constraints(max_calls=1)), key_registry=registry, audience=TOOL, tracker=SharedOnlyForSingleTokens()
        )


def test_usage_records_are_bound_to_the_issuer():
    """A delegate signs its own child's jti, so it can copy another grant's
    parent jti. That must not let it spend the other parent's allowance."""
    root = KeyPair.generate()
    victim_parent = CapabilityToken.parse(
        CapabilityToken.issue(
            issuer_keypair=root, iss=ROOT, sub=TOOL, capabilities=[TOOL],
            constraints=Constraints(max_calls=1), ttl_seconds=30, dlg=WORKER,
        )
    )[1]
    other_parent = victim_parent.model_copy(update={"jti": "other-grant", "constraints": Constraints(max_calls=5)})
    forged_child = victim_parent.model_copy(
        update={"iss": "agent:mallory", "dlg": None, "constraints": Constraints(max_calls=5)}
    )
    assert usage_key(forged_child) != usage_key(victim_parent)
    tracker = UsageTracker()
    tracker.check_and_record_chain([other_parent, forged_child])
    tracker.check_and_record(victim_parent)  # still has its one call
    with pytest.raises(ConstraintViolationError):
        tracker.check_and_record(victim_parent)


def test_usage_keys_cannot_be_forged_by_shifting_the_separator():
    root = KeyPair.generate()
    claims = CapabilityToken.parse(
        CapabilityToken.issue(issuer_keypair=root, iss="a:b", sub=TOOL, capabilities=[TOOL], ttl_seconds=30)
    )[1]
    shifted = claims.model_copy(update={"iss": "a", "jti": f"b:{claims.jti}"})
    assert usage_key(shifted) != usage_key(claims)
