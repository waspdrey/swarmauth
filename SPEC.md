# SwarmAuth Protocol Specification

**Version:** 0.1.0-draft
**Status:** MVP / Request for Comments

This is the *protocol's* version, separate from the Python SDK's package
version (`swarmauth` on PyPI, currently newer than this number) -- it only
advances on a backwards-incompatible change to the wire format itself (see
§13). The SDK has shipped several releases (new capabilities, bug fixes,
CI tooling) without changing the token format or verification algorithm,
so the protocol version correctly hasn't moved; a mismatch here is
expected, not stale documentation.

## 1. Abstract

SwarmAuth defines a compact, signed **Capability Token** format and a
verification protocol for authorizing one autonomous AI agent (or the tool
it wants to invoke) to act on behalf of another, for a short, bounded window
of time. It is designed for inter-agent and agent-to-tool calls inside
multi-agent ("swarm") systems, where today's common practice — passing raw
API keys, shared secrets, or unscoped bearer tokens between agents — creates
an unbounded blast radius when any one agent is compromised via prompt
injection, jailbreak, or malicious tool output.

SwarmAuth borrows the delegation model of OAuth 2.1 (a token that names an
issuer, an audience, and a scope) but drops everything in OAuth that assumes
a human is present to consent, a long-lived session exists, or a network
round-trip to an authorization server is acceptable on every call. A
Capability Token is self-contained, verifiable offline against a known
public key, and expires in seconds, not hours.

## 2. Threat Model

SwarmAuth assumes:

- **The LLM layer will be compromised.** Prompt injection (via tool output,
  documents, emails, or other agents' messages) can and will cause an agent
  to *decide* to take an unauthorized action. SwarmAuth does not attempt to
  prevent this — no authorization system can fix a model that has been
  convinced to misbehave.
- **The execution boundary must not trust the LLM's decision alone.** The
  point where a tool actually executes (a payment, a database write, a
  privileged API call) is where enforcement must happen, independent of the
  reasoning that led there.
- **Credentials leak.** Long-lived API keys or static shared secrets passed
  between agents are a standing liability: once leaked (via logs, a
  compromised agent, or a malicious dependency) they remain valid until
  manually revoked.
- **Agents are semi-trusted, not fully trusted.** Agent A may legitimately
  need to ask Agent B to do *something* narrow, without being handed
  Agent B's full authority.

SwarmAuth's design response:

| Risk | Mitigation |
|---|---|
| Compromised agent forges unlimited authority | Tokens carry an explicit `capabilities` allowlist; anything not listed is denied by default. |
| Leaked token used after the fact | `exp` is capped at 30 seconds from issuance; leaked tokens self-invalidate quickly. |
| Leaked token replayed rapidly within its lifetime | `constraints.max_calls`, `constraints.rate_limit_per_min`, and usage tracking keyed by issuer and `jti` bound repeat use. |
| Confused deputy (token used against the wrong target) | `sub` binds the token to a specific audience; verifiers must check `sub == audience`. |
| Runaway financial/resource impact despite a valid capability | `constraints.max_amount_usd` and `constraints.allowed_params` bound *what* an authorized call can do, not just *that* it's authorized. |
| Forged tokens | Ed25519 signatures over a canonical encoding of the claims; verifiers only trust known, pre-registered public keys. |

SwarmAuth explicitly does **not** solve: prompt injection detection, LLM
output filtering, or network-transport security (use TLS for transport as
you already would).

## 3. Token Structure

A JSON Capability Token (**JCT**) is a compact string of three
base64url segments separated by `.`, structurally similar to a JWS compact
serialization but with a fixed, narrow algorithm and claim set:

```
base64url(header) . base64url(payload) . base64url(signature)
```

### 3.1 Header

```json
{
  "alg": "EdDSA",
  "typ": "JCT",
  "kid": "<base64url-encoded 32-byte Ed25519 public key of the issuer>"
}
```

- `alg` is always `"EdDSA"` (Ed25519). SwarmAuth defines no algorithm
  negotiation — this is deliberate; algorithm agility in token formats is a
  recurring source of vulnerabilities (e.g. `alg: none` attacks).
- `kid` doubles as the issuer's raw public key, so a verifier that already
  trusts that key (via out-of-band registration/policy) needs no separate
  key-discovery step.

### 3.2 Payload (Claims)

| Claim | Type | Required | Description |
|---|---|---|---|
| `iss` | string | yes | Issuer agent ID, e.g. `"agent:requester-01"`. |
| `sub` | string | yes | Target agent or tool ID this token authorizes calling into, e.g. `"tool:process_payout"`. The audience. |
| `capabilities` | string[] | yes, non-empty | Capabilities granted. Exact match (`"tool:read_invoice"`) or a `prefix:*` wildcard (`"tool:*"`). |
| `constraints` | object | no (defaults empty) | See §3.3. |
| `iat` | integer | yes | Issued-at, Unix seconds. |
| `exp` | integer | yes | Expiry, Unix seconds. **`exp - iat` MUST be ≤ 30.** Verifiers reject tokens that violate this even if the signature is valid. Issuers MUST reject a requested lifetime above 30 seconds; they MUST NOT silently shorten it. |
| `jti` | string | yes (auto-generated) | Unique token ID (128-bit, base64url). Together with `iss`, the key for usage tracking, replay bounds and revocation. |
| `dlg` | string | no | Agent id allowed to mint one attenuated child (§12). A token with `dlg` set and no `prf` is not an execution credential. Omitted from the signed JSON when absent, never encoded as `null`. |
| `prf` | string | no | Parent JCT, compact serialization, attenuated by this token (§12). One hop only. Omitted from the signed JSON when absent, never encoded as `null`. |

### 3.3 Constraints

```json
{
  "max_calls": 1,
  "max_amount_usd": 1000.0,
  "rate_limit_per_min": 5,
  "allowed_params": { "destination_account": "acct_123" }
}
```

All fields are optional; an absent field means "no limit on that axis." All
present fields are enforced at the execution boundary, not just at
verification time — enforcement requires a stateful usage tracker keyed by
issuer and `jti` (see the reference SDK's `UsageTracker`), since fields like
`max_calls` and `rate_limit_per_min` are meaningless against a single
verification in isolation.

### 3.4 Canonicalization

The signature covers `base64url(header) + "." + base64url(payload)` as
ASCII bytes. Header and payload JSON are produced with:

- keys sorted lexicographically,
- no insignificant whitespace (`separators=(",", ":")`),
- `ensure_ascii=True` (every UTF-16 code unit outside printable ASCII is
  escaped as `\uXXXX`, so a non-BMP character becomes two surrogate
  escapes).
- `max_amount_usd`, when present, is a float written in Python `repr` form
  (`1000.0`, not `1000`).
- `dlg` and `prf`, when absent, are omitted. They are not encoded as JSON `null`.

Any conforming implementation MUST reproduce byte-identical JSON for the
same claims object, since Ed25519 verification is over these exact bytes.

## 4. Verification Algorithm

Given a token string `T` and an expected audience `A`, a verifier MUST:

1. Split `T` into `header_b64`, `payload_b64`, `sig_b64` on `.`; reject if
   not exactly 3 parts.
2. Base64url-decode and JSON-parse the header and payload; reject on
   failure.
3. Reject unless `header.typ == "JCT"` and `header.alg == "EdDSA"`.
4. Validate the payload against the claims schema (§3.2); reject on
   schema violation (missing/extra/mistyped fields).
5. Read `header.kid` as a raw 32-byte Ed25519 public key. That key is the
   only key the signature is checked against. It MUST also be a key the
   verifier already trusts for `claims.iss` (one configured public key, or
   a key registry). A verifier MUST NOT try every trusted key and ignore
   `kid`. A key that appears only in the header, and nowhere in the
   verifier's trust store, is not trusted. For a token with `prf` (§12),
   the child key is trusted only as a holder key, not as a root issuer.
6. Verify the Ed25519 signature over `header_b64 + "." + payload_b64`
   using the key from step 5. Reject on failure.
7. Reject unless `claims.exp - claims.iat <= 30`.
8. Reject unless `claims.iat - leeway <= now <= claims.exp + leeway`
   (`leeway` defaults to 2 seconds, to absorb clock skew, and must be an
   integer from 0 to 2. Revocations (§9) and usage records (§10) are kept
   only that long past `exp`, so a verifier refuses a larger leeway).
9. If a revocation store was supplied, reject if `claims.jti` is revoked
   (§9). This step is skipped when the verifier passes no revocation
   store — revocation is opt-in, not required to verify a token.
10. Delegation (§12). If `prf` is set, the parent token is verified through
    steps 1–9 and attenuation is enforced. If `dlg` is set and `prf` is
    absent, reject: the token is not an execution credential.
11. If an audience `A` was supplied, reject unless `claims.sub == A`.
12. Check that the capability required for the attempted action is present
    in `claims.capabilities` (exact or wildcard match); reject otherwise.
13. Check any parameters of the attempted call against
    `claims.constraints.allowed_params`; reject on mismatch.
14. If `max_calls`, `max_amount_usd`, or `rate_limit_per_min` is present
    and the verifier has no usage tracker, reject. Otherwise atomically
    check and update a usage record keyed by `iss` and `jti` against those limits;
    reject if the attempted action would violate any of them. For a
    delegated token, the parent's limits apply too: check and update the
    parent's and the child's records in one atomic step (§12, rule 7). If
    `max_amount_usd` is present on the token or its parent and the call
    reports no amount, reject; if `allowed_params` is non-empty and the
    call's parameters were not supplied, reject.

Steps 1–11 are pure functions of the token (plus, for step 9, the
revocation store's current state, and for step 10, the parent token) and
require no per-call local policy. Steps 12–14 require the verifier's local
policy (what capability does *this* call require?) and, for constraints, a
stateful tracker.

## 5. Sequence Diagram

```mermaid
sequenceDiagram
    participant A as Agent A (Requester)
    participant I as SwarmAuth Token Issuer
    participant B as Agent B / Tool (Capability Owner)

    A->>I: Request capability token (iss=A, sub=B, capabilities=[...], constraints, ttl<=30s)
    I->>I: Evaluate policy — is A allowed to request these capabilities against B?
    I-->>A: Signed Capability Token (JCT)
    A->>B: Tool call, with JCT attached (header/metadata)
    B->>B: Verify Ed25519 signature against issuer's trusted public key
    B->>B: Check exp/iat window
    B->>B: Check jti against revocation store, if one is configured
    B->>B: Check audience (sub == B)
    B->>B: Check required capability is in capabilities
    B->>B: Check constraints (max_calls, max_amount_usd, rate_limit, allowed_params)
    alt Token valid, unrevoked, and capability and constraints satisfied
        B->>B: Execute tool, record usage against jti
        B-->>A: Result
    else Invalid signature, expired, revoked, wrong audience, missing capability, or constraint violated
        B-->>A: Reject (InvalidSignatureError, TokenExpiredError, TokenRevokedError, CapabilityViolationError, ConstraintViolationError)
    end
```

Note that "SwarmAuth Token Issuer" is a role, not necessarily a separate
network service: in a decentralized deployment, Agent A can hold its own
Ed25519 keypair and self-issue tokens, with Agent B's trust in Agent A's
public key (and the capabilities A is allowed to grant) established by
out-of-band policy. In a centralized deployment, a dedicated issuer service
holds the signing key(s) and agents request tokens from it over an
authenticated channel. The JCT format and verification algorithm are
identical either way — SwarmAuth defines the token and the boundary check,
not the topology.

### 5.1 Authorization Envelopes, Evidence, and Finality

The reference SDK can map verified JCT claims into an interoperable
authorization envelope with four sections: `MANDATE`, `CONSTRAINTS`,
`VALIDITY`, and optional `APPROVAL_EVIDENCE`. This is an explicit mapping to
the emerging Agent Authorization Envelope shape, not a claim that an external
draft has standardized SwarmAuth's inner field names.

`MANDATE` MAY carry a human-readable `purpose`, an `accountable_owner`, and
explicit capability-pattern `exclusions`. Exclusions override grants: a final
capability covered by an exclusion MUST be denied even when it is also covered
by the mandate's capability list. A deployment MAY require purpose and owner
metadata at governed consequence boundaries. These fields add governance
context; they do not replace signed capabilities or constraints.

For high-consequence actions, deployments SHOULD call
`FinalConsequenceAuthorizer.authorize` immediately before the irreversible
commit. It rechecks the final target, capability, parameter constraints,
resource version, approval evidence, revocation state, and optional runtime
attestation. Approval-bound calls MUST use `max_calls=1`; the reference
in-memory consequence store atomically prevents reuse. The consequence
boundary MUST validate approval evidence against an authoritative approval
store (for example, `ApprovalGatekeeper.verify_evidence`); a hash supplied by
the requesting agent is not trusted evidence by itself.

Authorization decisions and execution outcomes MAY be emitted as compact
Ed25519-signed receipts. An outcome receipt carries the SHA-256 hash of its
decision receipt, creating a tamper-evident decision-to-result chain without
including a bearer credential. Approval evidence likewise hashes the exact
reviewed request and resulting human decision. Its cleartext capability,
subject, and requester fields MUST match both that authoritative record and
the final mandate; a valid approval for one action is not transferable to a
different action or agent.

Receipts MAY repeat the mandate's `purpose` and `accountable_owner` for audit
correlation. Their `evidence_kind` distinguishes an agent self-report, a
platform runtime record, and externally verifiable evidence. This label is a
provenance assertion by the receipt issuer, so consumers MUST still decide
whether that issuer is trusted for the claimed evidence class.

Delegation revocation stores SHOULD record parent/child (issuer, authorization ID) pairs so
revoking a parent immediately revokes every registered descendant. OAuth,
WIMSE, and Entra adapters MUST validate external credentials before mapping
their scopes into SwarmAuth capabilities; the reference adapters deliberately
require a deployment-supplied validation callback.

Pinned parameter comparisons preserve JSON types: booleans do not equal
integers. Non-finite numbers and values that cannot be represented as
canonical JSON are rejected. A final consequence carrying
`max_amount_usd` MUST supply its actual amount for a fresh ceiling check.
Runtime attestation adapters MUST enforce freshness as well as nonce and
agent identity binding.

The reference `AgentCAEATIdentityVerifier` composes deployment-provided
cryptographic validators for an organization AgentCA certificate and an Entity
Attestation Token (EAT). It requires the certificate, EAT, and envelope to bind
the same agent and key, checks a local trust-domain allowlist, and exposes
validated SHA-256 component measurements. The callbacks remain responsible
for certificate-chain validation, EAT signature/status validation, and their
own issuer policies; SwarmAuth does not treat unverified claims as identity.

## 6. Capability Naming Convention

Capabilities are opaque strings to the protocol, but the reference SDK and
this spec recommend `namespace:action` (e.g. `tool:process_payout`,
`agent:read_memory`, `db:query`), with an optional trailing `:*` wildcard
segment (`tool:*`) meaning "any action in this namespace." Wildcards should
be granted sparingly — they widen blast radius on token compromise exactly
as an unscoped credential would.

## 7. Error Conditions

Error semantics are protocol-level and language-independent; the `Code`
column is the stable identifier an implementation in any language should
use (e.g. as an enum, error subtype, or discriminant), separate from
whatever a particular SDK happens to name its exception class. The
`Exception` column shows the reference Python SDK's mapping, given for
concreteness, not as the normative name:

| Code | Exception (reference SDK) | Raised when |
|---|---|---|
| `MALFORMED_TOKEN` | `MalformedTokenError` | Token isn't 3 valid base64url/JSON segments matching the schema. |
| `INVALID_SIGNATURE` | `InvalidSignatureError` | Ed25519 verification fails. |
| `TOKEN_EXPIRED` | `TokenExpiredError` | `now > exp + leeway`, or `exp - iat > 30`. |
| `TOKEN_NOT_YET_VALID` | `TokenNotYetValidError` | `now < iat - leeway`. |
| `TOKEN_REVOKED` | `TokenRevokedError` | A revocation store (§9) was supplied and the token (`iss`, `jti`), or its parent, is revoked. |
| `AUDIENCE_MISMATCH` | `AudienceMismatchError` | `sub != audience`. |
| `UNKNOWN_ISSUER` | `UnknownIssuerError` | Verifying against a `KeyRegistry` (§8) that has no key registered for `claims.iss` at all. |
| `CAPABILITY_VIOLATION` | `CapabilityViolationError` | Required capability not in `capabilities`. |
| `CONSTRAINT_VIOLATION` | `ConstraintViolationError` | `max_calls`, `max_amount_usd`, `rate_limit_per_min`, or `allowed_params` would be violated, including a stateful limit with no usage tracker. |
| `DELEGATION_VIOLATION` | `DelegationError` | Attenuation widens the parent, the chain is longer than one hop, or a delegable token is presented as an execution credential (§12). |
| `POLICY_VIOLATION` | `PolicyViolationError` | Raised at issuance, not verification: the request is outside the issuer's configured grant. |

`spec/test-vectors/vectors.json` (see [spec/test-vectors/README.md](spec/test-vectors/README.md))
gives signed tokens and expected outcomes keyed by these same codes, so an
implementation can confirm it reproduces this table's behavior exactly
without needing to ask this repo anything further.

## 8. Key Registry and Rotation

Step 5 of the verification algorithm (§4) says a verifier reads `header.kid`
and accepts that signature only when the key is already trusted for
`claims.iss`. The reference SDK's `swarmauth.registry.KeyRegistry`
implements that policy store for the common case of many issuing agents:

- **Multi-issuer**: `keys_for(iss)` returns the trusted key(s) for a
  specific `iss`, so one verifier can trust many issuing agents without a
  separate `issuer_public_key=` per call.
- **Rotation without a hard cutover**: `register(iss, new_key, rotate=True)`
  adds `new_key` ahead of an issuer's existing key(s) rather than replacing
  them, so both the pre- and post-rotation key verify during a rollover
  window. `CapabilityToken.verify(token, key_registry=...)` tries every
  trusted key for `claims.iss` and accepts the first that verifies.
- **Revocation**: `revoke(iss, key)` (a single compromised key) or
  `revoke_issuer(iss)` (every key for that agent) take effect immediately
  for the next verification — there is no propagation delay because the
  registry is the verifier's own trust store, not a remote lookup.
- **Unknown issuer is distinct from a bad signature.** If no key was ever
  registered for `claims.iss`, verification raises `UnknownIssuerError`
  before any signature check runs, rather than `InvalidSignatureError` --
  this is a policy/registration gap (this verifier has no opinion about that
  issuer), not evidence of a forged token.

A verifier calls `CapabilityToken.verify(token, key_registry=...)` in place
of `issuer_public_key=...` (exactly one of the two is required); `swarmauth.
guard(...)` and `verify_and_check(...)` accept the same substitution.

## 9. Token Revocation

A JCT's short TTL (§4 step 7) bounds exposure, but 30 seconds is not always
short enough: an agent may be compromised, a session ended, or a specific
token issued in error, and a verifier needs to reject that exact token
immediately rather than wait out its remaining lifetime. Step 9 of the
verification algorithm (§4) is this check, and it is opt-in: a verifier
that passes no revocation store performs signature/expiry/audience/
capability/constraint checks exactly as before this section existed.

A token is named by its issuer and `jti` together: every store method takes
both. A delegate chooses its child's `jti`, so a store keyed by `jti` alone
would let revoking that child, or the delegate's tree, also revoke another
grant's token that carries the same `jti`. The verifier checks
`is_revoked(claims.iss, claims.jti)` for the token and, for a delegated
token, for its parent.

The reference SDK ships two interchangeable stores behind the same
`revoke(iss, jti, *, expires_at)` / `is_revoked(iss, jti) -> bool` shape
(`swarmauth.revocation.RevocationStore`):

- `swarmauth.revocation.InMemoryRevocationStore` — thread-safe,
  process-local. Correct for a single verifier process; the
  zero-dependency default.
- `swarmauth.backends.redis_backend.RedisRevocationStore` — the same
  revocation state shared across every verifier process, so a revocation
  issued against one process is honored by all of them. Requires the
  optional `redis` extra (`pip install swarmauth[redis]`).

The TypeScript SDK (`ts/`) ships the same shape as `RevocationStore`
(`revoke(iss, jti, { expiresAt })` / `isRevoked(iss, jti)`, either of which
may return a Promise) with `InMemoryRevocationStore` and
`InMemoryDelegationRevocationStore`. The JavaScript and Go SDKs use the same
shape. Delegation stores add `link(parent, child)` (by issuer and `jti` for
each side) and `revoke_tree(iss, jti, *, expires_at)` / `revokeTree`, which
revokes a token and every linked descendant.

Both stores key a revocation by issuer and `jti` (`token_key`: the number
of UTF-8 bytes in `iss` in decimal, `:`, `iss`, `:`, `jti`, so
`token_key("agent:café-🐝", "j1")` is `"16:agent:café-🐝:j1"` in every SDK;
`iss` must be non-empty) until the token's own `exp` plus
the verifier's maximum leeway — a JCT can never legitimately be accepted
after that, so there is never a reason to remember a revocation past that
point, and both stores forget it automatically without a cleanup job.
`revoke()` is a no-op for an already-expired `expires_at`, for the same
reason. This mirrors the usage-tracking backends' TTL design (§10) and is
a deliberate, narrower alternative to `KeyRegistry.revoke` (§8): the
registry revokes an issuer's *key* (every token that key ever signed,
including ones not yet issued), while a `RevocationStore` revokes one
already-issued token by issuer and `jti` without affecting any other token,
from that issuer or any other.

## 10. Distributed Usage Tracking

Constraint enforcement for `max_calls`, `max_amount_usd`, and
`rate_limit_per_min` (§3.3) requires state keyed by issuer and `jti` — meaningless
against a single verification in isolation. The reference SDK ships two
interchangeable trackers behind the same `check_and_record(claims, *,
amount=0.0)` shape:

- `swarmauth.middleware.UsageTracker` — in-memory, process-local. Correct
  for a single verifier process; the zero-dependency default.
- `swarmauth.backends.redis_backend.RedisUsageTracker` — the same
  constraint logic enforced atomically across multiple verifier processes
  or machines sharing one Redis instance, using optimistic-locking
  WATCH/MULTI/EXEC (not a Lua script, so its behavior is auditable in plain
  Python). State is keyed by issuer and `jti` under a TTL equal to the token's own
  maximum lifetime plus a small buffer — since a JCT can never legitimately
  be presented again after its own `exp`, there is never a reason to query
  its usage after that window, so Redis expiring the key is both correct
  and avoids unbounded key growth. Requires the optional `redis` extra
  (`pip install swarmauth[redis]`); it is never imported by
  `swarmauth.middleware` unless a caller explicitly imports it.

Both also provide `check_and_record_chain(chain, *, amount=0.0)`, which
reserves one call against every token of a verified delegation chain
atomically (§12 rule 7). A backend used with delegated tokens whose parent
carries limits must provide it.

Any backend satisfying the same `check_and_record` shape may be substituted;
the protocol does not mandate Redis specifically, only that constraint
enforcement be atomic wherever more than one process can verify tokens
against the same token.

A reservation is made before the tool runs and is never refunded. If a
shared backend commits a reservation but the verifier loses the reply, the
verifier cannot tell that apart from a reservation that never happened, so
it fails closed: the call is refused and the allowance stays spent. A retry
needs a fresh token. Refunding on an unknown outcome would reopen the
over-spend this section exists to prevent.

## 11. Security Considerations

- **30-second ceiling is a protocol invariant, not a default.** A verifier
  MUST reject any token where `exp - iat > 30`, even if that token carries
  a valid signature — this bounds the damage from an issuer that is
  tricked, buggy, or compromised into minting an unusually long-lived token.
- **Mint tokens at call time, and make sensitive ones single-use.** The
  reference SDKs default to a 10-second lifetime, well inside the ceiling.
  A short lifetime narrows the window in which a leaked token is useful;
  `constraints.max_calls = 1` closes it, because the usage tracker records
  the `jti` and rejects every later presentation. Tools that move money,
  change records, or run infrastructure commands SHOULD be granted
  single-use tokens.
- **No refresh tokens, no long-lived sessions.** Each delegated action gets
  its own token. This trades a small amount of issuance overhead for a hard
  ceiling on exposure window; given the sub-millisecond cost of Ed25519
  signing/verification, this trade is intentional.
- **Wildcards and broad `allowed_params`-free budgets should be treated as
  privileged grants** and audited like any other broad credential.
- **The in-memory `UsageTracker` is process-local by default.** A single
  process is exactly right for the two-agent examples in this spec; a
  deployment with multiple verifier processes or machines enforcing the
  same constraints against the same `jti` should use
  `RedisUsageTracker` (§10) or an equivalent atomic backend instead — the
  short token TTL bounds the damage of accidentally using the in-memory one
  in that setting to a single token's lifetime, but it will still
  under-enforce `max_calls`/`rate_limit_per_min` across processes.
- **Transport security is out of scope** — SwarmAuth assumes TLS (or
  equivalent) between agents; JCT integrity/authenticity is orthogonal to,
  and does not replace, transport confidentiality.
- **Key distribution is a deployment concern; revocation is not.** SwarmAuth
  does not mandate a specific PKI for how a `KeyRegistry` (§8) initially
  learns an issuer's public key — that's out-of-band policy, same as before.
  But once registered, rotation and revocation are immediate and in-process
  via the registry itself (§8): `kid` selects which trusted key signed the
  token, and a verifier's `KeyRegistry` is the trust root. A key that is
  only named by `kid` is not trusted.
- **Revoking a single token does not require revoking its issuer's key.**
  Use a `RevocationStore` (§9) to reject one compromised `jti`; reserve
  `KeyRegistry.revoke` (§8) for when the issuer's signing key itself is
  compromised, since that invalidates every token it ever signed.

- **Issuers enforce a grant before they sign.** The reference SDK's
  `IssuerPolicy` names which agent may mint which capability, for which
  audience, under which ceilings, and which delegate ids may appear in
  `dlg`. A signing key with no such grant will sign whatever it is asked.
- **Holder keys are not root keys.** A worker registered only as a holder
  can attenuate a parent that names them. A fresh token signed by that
  same key, with no `prf`, is not a root credential.
- **In-memory usage entries expire.** The reference in-memory tracker drops
  a `jti` shortly after `exp` (long enough to cover the default leeway) so
  the table does not grow for the life of the process. Redis keys already
  expire on their own.

## 12. Attenuated Delegation

One hop, so a worker can narrow a grant without being able to widen it or
mint a new one.

A **delegable** token has `dlg` set to an agent id and has no `prf`. It is
signed by a root key. Verifiers MUST reject it at an execution boundary.
Its only use is as the parent of a child token.

A **child** token has `prf` set to that parent and has no `dlg`. It is
signed by the holder key of `iss`. Verifiers MUST:

1. Trust the child key only as a holder key for `claims.iss`, registered
   out of band. A self-asserted `kid` is not enough: `dlg` names an agent
   id, not a key, so the verifier must already know that agent's public key.
2. Verify the parent as a root token (steps 1–9). The parent MUST NOT
   itself have `prf`.
3. Require `parent.dlg == child.iss` and `child.sub == parent.sub`.
4. Require `parent.iat <= child.iat` and `child.exp <= parent.exp`, and
   the child's own TTL still satisfies §3.2.
5. Require every child capability to be equal to, or narrower than, some
   parent capability. A parent entry ending in `:*` covers that prefix.
   A child MUST NOT introduce a wildcard the parent does not have.
6. Require every numeric parent limit (`max_calls`, `max_amount_usd`,
   `rate_limit_per_min`) to be present on the child and less than or equal
   to the parent. An absent parent limit may stay absent or be set. Every
   parent `allowed_params` pin must appear unchanged on the child. The
   child may add pins.

7. Charge every use of a child to the parent's usage record as well as the
   child's (§4 step 14). The parent's `max_calls`, `max_amount_usd`, and
   `rate_limit_per_min` are a ceiling across all of its children combined;
   otherwise a delegate could mint N children and spend N times the
   parent's allowance. The two records are checked together and updated
   only if both allow the call. Usage records are keyed by the token's
   `iss` and `jti` together: a delegate chooses its child's `jti`, so a
   record keyed by `jti` alone would let it copy another grant's parent
   `jti` and spend that parent's allowance.

The reference SDK exposes this as `CapabilityToken.attenuate` /
`TokenIssuer.attenuate`, and as `KeyRegistry.register_holder`, and enforces
rule 7 with `UsageTracker.check_and_record_chain`.

## 13. Versioning

This is `0.1.0-draft`, the MVP surface. Backwards-incompatible changes to
the header/claims schema will bump the `typ` value away from `"JCT"` (or
introduce a versioned successor, e.g. `"JCT2"`) so that old and new
verifiers never silently misinterpret each other's tokens.
