# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed (breaking)

- **Revocations are keyed by issuer and `jti`.** Every revocation store
  method now takes the token's issuer as well as its `jti`, in Python,
  TypeScript, JavaScript and Go: `revoke(iss, jti, ...)`,
  `is_revoked(iss, jti)` / `isRevoked(iss, jti)` / `IsRevoked(iss, jti)`,
  `revoke_tree(iss, jti, ...)` / `revokeTree` / `RevokeTree`, and `link`
  with the issuer and `jti` of both parent and child (keyword-only in
  Python, one options object in TypeScript and JavaScript). A delegate
  chooses its child's `jti`, so with stores keyed by `jti` alone, revoking
  that child or the delegate's tree could also revoke another grant's token
  that carried the same `jti`. Old `jti`-only calls raise `TypeError`
  instead of silently revoking nothing. New helpers: `token_key`
  (Python), `tokenKey` (TypeScript, JavaScript), `TokenKey` (Go). Custom
  `RevocationStore` implementations need the same signatures. The JavaScript
  and TypeScript verifiers refuse a store whose `isRevoked` still takes one
  argument, because it would read the issuer as the `jti` and miss every
  revocation. Keys count the issuer in UTF-8 bytes in every SDK, so the
  same issuer gets the same key everywhere (usage keys included). Empty
  `iss` and `sub` claims are now malformed in Python and TypeScript, as
  they already were in JavaScript and Go.
- **Upgrading a shared Redis revocation store.** The new code does not read
  revocations stored under the old `jti`-only keys. Before upgraded
  verifiers accept traffic, either revoke again with
  `revoke(iss, jti, expires_at=...)` every token that must stay revoked, or
  stop every old verifier and wait at least 35 seconds (the 30 s lifetime
  ceiling, 2 s of leeway at each end, plus 1 s). A
  `FinalConsequenceAuthorizer` envelope has its own validity window, which
  can be longer than that, so revoke each live envelope's
  `authorization_id` again under its issuer, or wait until its `expires_at`
  plus 3 seconds. **Rolling back** has the same gap the other way: the old
  code does not read issuer-bound keys, so revoke again, by `jti`, every
  token revoked after the upgrade that must stay revoked.
- **Python verifier leeway is capped at 2 seconds**
  (`swarmauth.MAX_LEEWAY_SECONDS`), as it already was in TypeScript,
  JavaScript and Go. Revocations and usage records are kept only that long
  past `exp`, so a larger leeway could accept a revoked or spent token once
  they were forgotten. A larger `leeway_seconds` now raises `ValueError`.

### Added

- OAuth Rich Authorization Requests profile (SPEC.md §14). A verified JCT's
  grant can be published as one RFC 9396 `authorization_details` object of
  type `https://waspdrey.github.io/swarmauth/rar/capability/v1`, without
  changing the JCT or its signed bytes. `to_authorization_details` /
  `from_authorization_details` (Python), `toAuthorizationDetails` /
  `fromAuthorizationDetails` (TypeScript, JavaScript) and
  `ToAuthorizationDetails` / `FromAuthorizationDetails` (Go) are checked
  against the new shared `spec/test-vectors/rar-vectors.json`. JSON Schema in
  `spec/rar/`, also served at the type URI.
- RFC 7662 introspection: `swarmauth.introspect`, `ControlPlane.introspect`
  and `POST /introspect` on `ControlPlaneHTTPApp` (role `introspector`)
  return `authorization_details` at the top level. Refused tokens answer
  `{"active": false}` only.
- `OAuthDelegationAdapter` reads an upstream token's `authorization_details`
  as well as `scope`; its limits and pins bound the issued JCT.
  `scope_to_capability` is now optional.
- Issuer ceilings, the two-scope check (§14.6): `KeyRegistry` can hold, per
  issuer, the most that issuer may ever authorize. Verification rejects a
  token outside it with `POLICY_VIOLATION`, so a leaked or misused signing
  key can no longer mint authority its owner was never given. In all four
  SDKs; opt-in, nothing changes for issuers without a ceiling.
- README: an OAuth RAR section, and a related-work section citing AuTHENA
  (Guo et al., JPMorgan Chase & Co., arXiv:2612.19981).
- Exact-call approvals (§14.7): `ApprovalGatekeeper.request(params=...,
  amount_usd=...)` binds an approval to the capability, target, parameters
  and amount through `call_hash`, carried in approval evidence version 1.1.

### Changed

- `FinalConsequenceAuthorizer` recomputes the call hash before commit and
  rejects a call that differs from the approved one, or a token that does
  not pin every approved parameter. It refuses version 1.0 (unbound)
  approval evidence unless created with `allow_unbound_approvals=True`.
  Version 1.0 evidence still parses and still verifies against its store,
  and its bytes and digests are unchanged.
- `SQLiteApprovalStore` adds a `call_hash` column to existing databases on
  open.
- `ControlPlaneHTTPApp` responses carry `Cache-Control: no-store`.

- Go SDK in `go/` (`github.com/waspdrey/swarmauth/go`), restored from the
  work merged in #8/#9 that dropped off `main`. It verifies JCTs against the
  shared test vectors, enforces audience, capability, parameter pins and
  usage limits with `Authorize`, and wraps an `http.Handler` with
  `HTTPMiddleware`. A delegated child is charged against its parent's limits
  in one atomic step, so sibling children cannot each spend the parent's
  allowance. New `MemoryRevocationStore` and
  `MemoryDelegationRevocationStore` (`Link`, `RevokeTree`) keep each
  revocation until the token's `exp` plus the 2s leeway. CI runs gofmt,
  `go test -race` and `go vet`.
- `swarmauth inspect`, `verify` and `policy-check` offline diagnostics
  (also `python -m swarmauth`), restored from #9, and
  `IssuerPolicy.from_dict` for loading a trusted JSON policy file.

- Interoperable authorization envelopes with explicit `MANDATE`,
  `CONSTRAINTS`, and `VALIDITY` AAE mapping plus stable envelope digests.
- Compact approval evidence that hashes the exact reviewed request and its
  human decision without copying sensitive summaries into downstream tokens.
- Ed25519-signed authorization-decision and execution-outcome receipts, with
  outcome receipts cryptographically linked to their originating decision.
- Pluggable proof-of-execution identity for TPM, TEE, SPIFFE, WebAuthn, and
  cloud-attestation validators, bound to a fresh authorization challenge.
- PACE-style single-action approval enforcement and descendant revocation.
- A final-consequence authorizer that rechecks the exact target, payload
  constraints, resource version, approval, revocation, and execution identity
  immediately before commit.
- Validated-claims adapters for generic OAuth delegation, WIMSE workloads,
  and Microsoft Entra Agent ID/OBO flows.
- Governance-aware mandates with explicit `purpose`, capability `exclusions`,
  and `accountable_owner`, plus receipt-level `evidence_kind` provenance.
- A federated trust-domain adapter that binds an organization-verified AgentCA
  certificate to fresh Entity Attestation Token evidence and attested component
  hashes.
- An Ed25519 AgentCA/EAT verification micro-benchmark with ATI's published
  174-microsecond result recorded as a directional, non-equivalent reference.
- TypeScript SDK: `RevocationStore` interface, `InMemoryRevocationStore`, and
  `InMemoryDelegationRevocationStore` with cascading `revokeTree`, mirroring
  `swarmauth/revocation.py`. `verify` takes an optional `revocationStore` and
  rejects a revoked token, or a delegated token whose parent is revoked, with
  `TokenRevokedError` (SPEC.md §4 step 9).
- TypeScript SDK parity with Python: `attenuate`, `issue({ dlg })`,
  `KeyRegistry` rotation and key revocation, `Grant`, `IssuerPolicy`,
  `TokenIssuer`, `PolicyViolationError`, `UsageTracker`, and
  `verifyAndCheck`.
- JavaScript SDK: `UsageTracker`, `InMemoryRevocationStore`,
  `InMemoryDelegationRevocationStore`, `TokenIssuer`, and `KeyRegistry`
  `revoke` / `revokeHolder` / `revokeIssuer`. `attenuate` takes an optional
  `revocationStore`, refuses a revoked parent, and links the child.
- `check_and_record_chain` on `UsageTracker` and `RedisUsageTracker`
  (`checkAndRecordChain` in TypeScript and JavaScript).
- Six cross-language test vectors for issuance byte parity and strict
  schema validation.

### Security

- **Usage records are keyed by issuer and `jti`.** A delegate chooses its
  child's `jti`, so with records keyed by `jti` alone it could copy another
  grant's parent `jti` and spend that parent's allowance in a shared
  tracker. Python (in-memory and Redis), TypeScript, JavaScript and Go now
  key each record by the length-prefixed issuer plus `jti` (`usage_key`,
  `usageKey`, `UsageKey`). Redis usage keys change format and old counters
  are not read: when upgrading, stop every old verifier and wait at least
  35 seconds before an upgraded one accepts tokens, so a spent single-use
  token issued before the upgrade can't be accepted again.
- **Delegated limits are now shared.** A delegate could mint any number of
  children from one parent and spend the parent's `max_calls`,
  `max_amount_usd`, and `rate_limit_per_min` once per child, because usage
  was keyed only by the child's `jti`. All three SDKs now charge a delegated
  call to the verified parent and child together, atomically; a tracker
  without `check_and_record_chain` is refused for a parent with limits.
- The execution boundary fails closed when it cannot enforce a limit: a
  budgeted token with no amount, a token that pins parameters with no
  params, and a boolean amount are rejected. **Breaking:** `guard` with no
  `amount_kwarg` (`amountArg`) now rejects a token that sets
  `max_amount_usd` instead of charging it 0.
- The JavaScript `guard` forwarded neither `revocationStore` nor
  `leewaySeconds`, so revoked tokens passed through it. It now forwards both.
- Base64url decoding is strict in every SDK: characters outside the
  alphabet and `=` padding are `MALFORMED_TOKEN` instead of being dropped.
- The TypeScript and JavaScript parsers enforce the claims schema (SPEC.md
  §4 step 4) as Python does: unknown claims or constraint fields,
  non-integer `iat`/`exp`, and mistyped limits are rejected.
- Pins compare with structural JSON equality in TypeScript and JavaScript.
  JavaScript never matched an object or array pin and TypeScript was
  sensitive to key order; `true` no longer matches `1` in either.
- `leewaySeconds` must be an integer from 0 to 2 in TypeScript and
  JavaScript, as in Go. Revocations are kept for 3 seconds past `exp` in the
  Python, TypeScript and JavaScript stores, so a revoked token cannot be
  accepted again inside that leeway.
- JavaScript refuses a usage tracker or revocation store that answers with
  a Promise, so a guarded tool never runs before its reservation settles.
  TypeScript re-checks token lifetimes after an asynchronous revocation
  lookup.

### Fixed

- Bind approval evidence to the exact capability, target, and requesting
  agent so a valid approval cannot be replayed for a different mandate.
- Enforce pinned parameter types strictly; JSON boolean values can no longer
  satisfy numeric `0`/`1` constraints through Python equality semantics.
- Reject stale or future execution attestations and non-finite/non-canonical
  JSON values before signing, hashing, or consuming a single-use approval.
- Enforce final-consequence amount ceilings and validate payloads before
  mutating replay state.
- Prevent attenuation from revoked parents, cascade revocation to children
  linked after parent revocation, and purge expired delegation links.
- Enforce type-specific signed-receipt schemas so execution outcomes always
  reference a decision receipt and decision receipts cannot masquerade as
  outcomes.
- TypeScript dropped the low surrogate of any non-BMP character (an emoji)
  when signing, so such tokens differed from every other SDK.
- JavaScript could not sign a boolean pin and did not escape non-ASCII text
  the way Python's `ensure_ascii` does.
- TypeScript signed a whole-number `maxAmountUsd` as `1000` instead of
  Python's `1000.0`; both TypeScript and JavaScript now use Python's float
  `repr`, including exponent forms.
- The TypeScript `tsconfig.json` names its Node types, so the package also
  builds with TypeScript 6.

## [0.1.8] - 2026-11-09

### Added

- Agent and tool control plane with SQLite persistence, tenant scoping, RBAC,
  authenticated WSGI access, trust registration, key revocation, and decision
  evidence.
- High-stakes human approval gates with signed expiring links, Slack, email,
  webhook delivery, and an approval HTTP endpoint.
- Control-plane and approval examples, threat model, design-partner brief, and
  an approachable architecture guide.

### Changed

- **Breaking: the token lifetime ceiling is now 30 seconds, down from 300.**
  `MAX_TTL_SECONDS` is 30 in the Python, JavaScript, and TypeScript SDKs, and
  SPEC.md §3, §4 step 7, and §11 now require `exp - iat <= 30`. A leaked
  token is useful for at most 30 seconds plus the 2-second leeway, instead of
  five minutes. Verifiers on this version reject tokens with a longer
  lifetime minted by an older issuer (`TOKEN_EXPIRED`); tokens minted by this
  version still verify on older verifiers. The wire format is unchanged.
- **The default token lifetime is 10 seconds**, down from 60, for `issue`,
  `attenuate`, and `TokenIssuer` in all three SDKs. Mint the token when the
  tool is called. A delegation chain (parent, attenuation, tool call) has to
  finish inside the parent's lifetime.
- `IssuerPolicy` grants default to the new 30-second ceiling, and a
  `max_ttl_seconds` above 30 is rejected.
- SPEC.md §11 recommends single-use tokens (`max_calls = 1`) for tools that
  move money, change records, or run infrastructure commands. The usage
  tracker records the `jti`, so a replayed single-use token is rejected on its second
  presentation regardless of how much lifetime it has left.
- `spec/test-vectors/vectors.json` is regenerated for the 30-second ceiling
  (`ttl_ceiling_exact_30_is_ok`, `ttl_ceiling_31_rejected`).

### Fixed

- The TypeScript SDK's `issue` silently shortened a `ttlSeconds` above the
  ceiling. It now throws `RangeError`, as SPEC.md §3 requires, matching the
  Python and JavaScript SDKs.

## [0.1.7] - 2026-09-22

### Added

- **Issuer policy.** `IssuerPolicy` / `Grant` tell `TokenIssuer` which agent
  may mint which capability, for which audience, under which ceilings, and
  which delegate ids `dlg` may name. A request outside the grant raises
  `PolicyViolationError` and is not signed.
- **Runtime token attachment.** `use_token` puts the JCT in a context var
  that `@guard` reads when the caller did not pass `token=`. That is how a
  framework `invoke` supplies a token the model never sees.
- **One-hop attenuation.** A parent token with `dlg` cannot be presented to
  a tool. The named holder, registered with `KeyRegistry.register_holder`,
  mints one narrower child. Holder keys are not root issuers. See SPEC.md §12.
- **JavaScript SDK** in `js/`, checked against `spec/test-vectors` on every
  CI run. npm publish is `.github/workflows/npm.yml` (requires the
  `NPM_TOKEN` secret).
- **Execution-boundary example** at `examples/execution_boundary.py`.

### Changed

- Issuers reject `ttl_seconds` above 300 instead of silently clamping it.
- `@guard` binds `audience` to the capability string when `audience` is omitted.
- Verification checks `kid` against the one trusted key that must verify the
  signature. A different trusted key is not tried.
- A token that declares `max_calls`, `max_amount_usd`, or `rate_limit_per_min`
  is rejected when no usage tracker is provided.
- In-memory usage and revocation stores drop entries after they expire.
- The JavaScript package README documents install, issuance, `guard` /
  `useToken`, and one-hop attenuation.

### Security

- The checks above close the gaps where a token's `kid`, audience, or
  stateful limits could be ignored, and where a worker key registered for
  delegation could mint a fresh root token.

- **Cross-language test vectors**: `spec/test-vectors/vectors.json` gives
  byte-exact signed tokens and expected outcomes (including temporal/expiry
  edge cases at the exact leeway boundaries), so an independent
  implementation in any language can verify it matches this one without
  needing to ask. Generated by `scripts/generate_test_vectors.py`, enforced
  against this SDK by `tests/test_spec_vectors.py` on every test run. See
  `spec/test-vectors/README.md`.
- **TypeScript reference implementation** (`ts/`, `@swarmauth/core`, not yet
  published to npm): core protocol only (issue/verify/parse,
  capability/parameter checks), zero runtime dependencies (Ed25519 via the
  standard Web Crypto API), validated against the same
  `spec/test-vectors/vectors.json` as this SDK. `KeyRegistry` and
  `RevocationStore` not yet ported; see `ts/README.md`.
- SPEC.md §7 now defines stable, language-independent error codes
  (`TOKEN_EXPIRED`, `INVALID_SIGNATURE`, etc.), separate from the reference
  Python SDK's exception class names, for other implementations to target.

## [0.1.6] - 2026-09-21

### Fixed

- **Bug**: `UnknownIssuerError` — raised by `CapabilityToken.verify(...,
  key_registry=...)` and `KeyRegistry`, and documented as such — was never
  exported from top-level `swarmauth`, unlike every sibling exception.
  `from swarmauth import UnknownIssuerError` raised `ImportError`; use
  `swarmauth.exceptions.UnknownIssuerError` if pinned to `0.1.5`. Found by
  smoke-testing the published package from a clean install outside the
  dev tree — no existing test imported from top-level `swarmauth`, only
  from submodules, so nothing exercised `__init__.py`'s actual export
  list. Added `tests/test_public_api.py` to catch this class of bug for
  any future exception, not just this one.

## [0.1.5] - 2026-09-21

### Added

- **Token revocation**: `CapabilityToken.verify`, `verify_and_check`, and
  `guard()` all accept an optional `revocation_store`, letting a verifier
  reject a specific, otherwise-valid token before its signed expiry —
  needed for incident response and agent/session offboarding.
  `InMemoryRevocationStore` covers a single process; `RedisRevocationStore`
  (`swarmauth.backends.redis_backend`) shares revocations across every
  verifier process and expires its keys automatically, so no cleanup job
  is required.
- New `TokenRevokedError` exception, raised by `CapabilityToken.verify` when
  a presented token's `jti` has been revoked.

### Fixed

- **Security**: `@guard()` now binds positional and keyword arguments to the
  protected callable's real signature before evaluating `allowed_params`.
  Parameter constraints can no longer be bypassed by invoking a tool with
  positional arguments.
- **Security**: budget accounting now rejects non-finite (`NaN`, infinity),
  negative, and non-numeric amounts before they reach either usage tracker.
  This prevents `NaN` from bypassing a `max_amount_usd` ceiling and poisoning
  subsequent in-memory accounting.

## [0.1.2] - 2026-09-19

### Fixed

- **Bug**: `secure_tool_call` (and therefore every framework adapter built on
  it — `secure_langchain_tool`, `secure_crewai_tool`, `secure_autogen_function`,
  `secure_mcp_tool`) silently dropped `amount_kwarg`, raising `TypeError` for
  anyone combining a framework adapter with `max_amount_usd` budget
  constraints. Only the raw `@guard()` decorator ever supported it. `0.1.1`
  is yanked on PyPI because of this; upgrade to `0.1.2`.

## [0.1.1] - 2026-09-19

### Changed

- Switched `license` to an SPDX expression (`MIT`) instead of a deprecated
  TOML table, and added PyPI classifiers and `project.urls` (Homepage,
  Repository, Issues, Documentation, Changelog) so the package page shows
  proper metadata and links.
- Added PyPI/CI/license/Python-version badges to the README.

## [0.1.0] - 2026-09-19

Initial release.

### Added

- Ed25519-signed, short-lived (≤300s) capability tokens (`CapabilityToken`,
  `TokenIssuer`) scoping exactly what an agent-to-agent or agent-to-tool call
  is authorized to do.
- `Constraints`: rate limits, call caps, budget caps, and parameter
  allowlists enforced at verification time.
- `KeyRegistry` for multi-issuer trust and key rotation without a hard
  cutover.
- `UsageTracker` (in-memory) and `RedisUsageTracker` (opt-in `redis` extra)
  for atomic constraint enforcement, the latter across every verifier
  process in a swarm.
- `guard` decorator and `secure_tool_call` for gating a plain Python
  callable on a valid token before it executes.
- Framework adapters: `secure_langchain_tool`, `secure_crewai_tool`,
  `secure_autogen_function`, `secure_mcp_tool` — each a thin, dependency-free
  wrapper tested against real LangChain, ag2, and MCP installs.

[0.1.8]: https://github.com/waspdrey/swarmauth/releases/tag/v0.1.8
[0.1.7]: https://github.com/waspdrey/swarmauth/releases/tag/v0.1.7
[0.1.6]: https://github.com/waspdrey/swarmauth/releases/tag/v0.1.6
[0.1.5]: https://github.com/waspdrey/swarmauth/releases/tag/v0.1.5
[0.1.2]: https://github.com/waspdrey/swarmauth/releases/tag/v0.1.2
[0.1.1]: https://github.com/waspdrey/swarmauth/releases/tag/v0.1.1
[0.1.0]: https://github.com/waspdrey/swarmauth/releases/tag/v0.1.0
