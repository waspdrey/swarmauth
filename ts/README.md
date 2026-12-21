# @swarmauth/core (TypeScript)

TypeScript reference implementation of the SwarmAuth JSON Capability Token
(JCT) protocol. See the [top-level README](../README.md) for what SwarmAuth
is and why; see [SPEC.md](../SPEC.md) for the protocol itself, which this
package implements.

**Zero runtime dependencies.** Ed25519 via the standard Web Crypto API
(`globalThis.crypto.subtle`) -- works unmodified in Node.js 19+, browsers,
Deno, Bun, and Cloudflare Workers. No `npm install` of a crypto library
required.

## Status

Early, but at parity with the Python SDK's core: issue, verify, parse,
capability and parameter checks, one-hop delegation (`attenuate` and
verification), `KeyRegistry` rotation and key revocation, token revocation
with cascading (descendant) revocation, `IssuerPolicy` / `TokenIssuer`, and
`verifyAndCheck` with an in-memory `UsageTracker`. Every root vector in
[`spec/test-vectors/vectors.json`](../spec/test-vectors/) is re-signed byte
for byte, and every vector verifies with the same outcome as in Python
(`npm test`). **Not yet ported:** a shared (Redis) usage tracker or
revocation store, approvals, receipts, and framework adapters. Contributions
welcome; match the Python SDK's shape rather than inventing a different API
surface for the same concept.

## Install

Not yet published to npm. For now:

```bash
cd ts
npm install
npm run build
```

## Quickstart

```typescript
import { KeyPair, issue, verify, checkCapability } from "@swarmauth/core";

const toolKeys = await KeyPair.generate();

const token = await issue({
  issuerKeyPair: toolKeys,
  iss: "agent:requester-01",
  sub: "tool:process_payout",
  capabilities: ["tool:process_payout"],
  constraints: { maxAmountUsd: 1000, allowedParams: { destination_account: "acct_1" } },
  ttlSeconds: 30,
});

// ... token travels to whatever verifies the tool call ...

const claims = await verify(token, {
  issuerPublicKey: toolKeys.publicBytes,
  audience: "tool:process_payout",
});
checkCapability(claims, "tool:process_payout"); // throws CapabilityViolationError if not granted
```

`issue`/`verify`/`sign` are `async` (Web Crypto's API is Promise-based);
everything else (`parse`, `checkCapability`, `checkParams`) is synchronous,
matching which operations touch the crypto layer in the Python SDK.

## Enforcing a call

`verify` proves a token is genuine and current. Before a tool acts, call
`verifyAndCheck`, which also checks the capability, the pinned parameters
and the stateful limits, and fails closed when it cannot enforce one: a pin
with no `params`, a budget with no `amount`, or a limit with no `tracker` is
rejected.

```typescript
import { UsageTracker, verifyAndCheck } from "@swarmauth/core";

const tracker = new UsageTracker(); // one per process, shared by every verifier of these tokens

await verifyAndCheck(token, {
  issuerPublicKey: toolKeys.publicBytes,
  audience: "tool:process_payout",
  requiredCapability: "tool:process_payout",
  params: { destination_account: "acct_1" },
  amount: 250,
  tracker,
});
```

Pins compare as JSON: `true` never matches `1`, and a missing parameter
never matches `null`.

## Delegation

```typescript
import { KeyRegistry, TokenIssuer, attenuate, issue } from "@swarmauth/core";

const parent = await issue({ issuerKeyPair: rootKeys, iss: "agent:root", sub: "tool:process_payout",
  capabilities: ["tool:*"], constraints: { maxCalls: 3, maxAmountUsd: 100 }, ttlSeconds: 30, dlg: "agent:worker" });

const child = await attenuate({ issuerKeyPair: workerKeys, parent, iss: "agent:worker",
  capabilities: ["tool:process_payout"], constraints: { maxCalls: 1, maxAmountUsd: 40 } });

const registry = new KeyRegistry();
registry.register("agent:root", rootKeys.publicBytes);
registry.registerHolder("agent:worker", workerKeys.publicBytes); // a holder key is never a root
```

The parent's limits are shared by every child minted from it: when the
parent declares `maxCalls`, `maxAmountUsd` or `rateLimitPerMin`,
`verifyAndCheck` charges each delegated call to the child and the parent
together, so a worker cannot mint siblings to multiply the parent's budget.
A parent with none of those limits is not charged.
A custom tracker therefore needs `checkAndRecordChain` as well as
`checkAndRecord`. `TokenIssuer` wraps a key pair and an optional
`IssuerPolicy` and refuses to issue or attenuate outside it.

For key rotation, `registry.register(iss, newKey, { rotate: true })` keeps
the old key valid until `registry.revoke(iss, oldKey)`.

## Revocation

Pass a `revocationStore` to `verify` to reject a specific token before its
expiry (SPEC.md §9). It is checked only after the signature and lifetime
checks pass. A token is named by its issuer and `jti` together. For a
delegated token, the parent is checked too, so revoking a parent rejects
every token attenuated from it.

```typescript
import { InMemoryRevocationStore, parse, verify } from "@swarmauth/core";

const revocations = new InMemoryRevocationStore();
const { iss, jti, exp } = parse(token).claims;
revocations.revoke(iss, jti, { expiresAt: exp }); // forgotten automatically after exp

await verify(token, { issuerPublicKey: toolKeys.publicBytes, revocationStore: revocations });
// throws TokenRevokedError
```

### Cascading revocation

`InMemoryDelegationRevocationStore` (same name and shape as in the Python SDK)
also records parent/child links, so revoking one authorization revokes every
registered descendant at any depth -- for example an agent session, the
delegable token it was given, and every token attenuated from that.

```typescript
import { InMemoryDelegationRevocationStore, parse, verify } from "@swarmauth/core";

const revocations = new InMemoryDelegationRevocationStore();

// Register each link when the child is minted or first seen.
const parentClaims = parse(parentToken).claims;
const childClaims = parse(childToken).claims;
revocations.link({
  parentIss: "app:sessions", parentJti: "session-42",
  childIss: parentClaims.iss, childJti: parentClaims.jti, childExpiresAt: parentClaims.exp,
});
revocations.link({
  parentIss: parentClaims.iss, parentJti: parentClaims.jti,
  childIss: childClaims.iss, childJti: childClaims.jti, childExpiresAt: childClaims.exp,
});

// Revoke the session and everything derived from it.
revocations.revokeTree("app:sessions", "session-42", { expiresAt: parentClaims.exp });

await verify(childToken, { registry, revocationStore: revocations });
// throws TokenRevokedError
```

`revoke` on this store still revokes only the one `jti`. A child linked after
its ancestor was revoked is revoked immediately. Both stores are
process-local; for several verifier processes, implement the
`RevocationStore` interface over shared storage. Its methods may return
Promises, and `verify` awaits them.

## A note on interop with the Python SDK's `KeyPair`

`KeyPair.fromPrivateBytes(seed)` accepts the same raw 32-byte Ed25519 seed
as Python's `KeyPair.from_private_bytes` / `.private_bytes` -- a key
generated by one SDK can be loaded by the other. Web Crypto has no `raw`
import format for Ed25519 *private* keys (only public keys), so this method
wraps the seed in a fixed, well-known 16-byte PKCS8/DER envelope before
handing it to `crypto.subtle.importKey` -- see the comment in
[`src/crypto.ts`](src/crypto.ts) for exactly why that's safe (Ed25519 has no
algorithm parameters, so the envelope is a constant).

## A note on canonical JSON

Every signature covers a canonical JSON encoding (SPEC.md §3.4): sorted
keys, no whitespace, non-ASCII escaped. `JSON.stringify` alone does neither
of the first two on its own terms needed here (key order, `ensure_ascii`
escaping) -- see [`src/canonicalJson.ts`](src/canonicalJson.ts), which
implements this explicitly and is the piece `spec/test-vectors` most
directly exercises. If you're porting SwarmAuth to a third language, this
file (and matching it against the vectors) is where to start.

JavaScript's `number` type doesn't distinguish `250.0` from `250` the way
Python's `float`/`int` do. `max_amount_usd` is a float in the schema, so it
is always written with Python's `repr` (`1000.0`, `1e-05`, `1e+16`); the
`whole_number_amount_signs_as_float` vector checks this. A whole-number
float inside `allowed_params` still canonicalizes as an integer, since JSON
values there carry no Python type; pin integers or strings in fixtures that
must match the Python SDK byte for byte.

## Testing

```bash
npm test
```

Runs [`test/vectors.test.ts`](test/vectors.test.ts) against
`spec/test-vectors/vectors.json` using Node's built-in test runner (no
test-framework dependency either) -- including the temporal/leeway boundary
cases, using `node:test`'s built-in `Date` mocking rather than real sleeps --
and [`test/revocation.test.ts`](test/revocation.test.ts) for the revocation
stores and their use in `verify`.

## OAuth RAR and issuer ceilings

`toAuthorizationDetails(claims)` publishes a verified token's grant as one
RFC 9396 `authorization_details` object (SPEC.md §14). It is async because
Web Crypto hashes the parent of a delegated child.
`fromAuthorizationDetails(value)` parses an object, or picks the SwarmAuth
object out of an array.

A parsed object can also be an issuer's ceiling. With one registered,
`verify` rejects any token for that issuer that does not fit inside it, with
`PolicyViolationError`:

```ts
import { KeyRegistry, RAR_TYPE, fromAuthorizationDetails } from "@swarmauth/core";

const registry = new KeyRegistry();
registry.register("agent:buyer", buyerPublicKey, {
  ceiling: fromAuthorizationDetails({
    type: RAR_TYPE,
    locations: ["tool:payments"],
    actions: ["payment:send"],
    limits: { max_amount: { currency: "USD", amount: "100.0" } },
  }),
});
```
