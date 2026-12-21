# SwarmAuth

Signed, short-lived capability tokens for tool calls made by autonomous agents.

A token names the tool it is for, the capabilities it grants, and the limits on calls, spend, and parameters. Every token expires within 30 seconds (10 by default). The signing key and the issuer policy stay in a process the model cannot call. The runtime attaches the token with `useToken` before the tool runs.

This package speaks the same [JCT](https://github.com/waspdrey/swarmauth/blob/main/SPEC.md) wire format as [swarmauth on PyPI](https://pypi.org/project/swarmauth/). Node.js 18 or newer. ECMAScript modules. No runtime dependencies.

## Install

```bash
npm install swarmauth
```

## Quickstart

`privateKey` is a 32-byte Ed25519 seed. Call `policy.check` before `issue`. `issue` signs whatever you pass it. The policy is what refuses a grant the issuer was not configured to make.

```js
import { randomBytes } from "node:crypto";
import {
  Grant,
  IssuerPolicy,
  UsageTracker,
  guard,
  issue,
  publicKeyFromSeed,
  useToken,
} from "swarmauth";

const privateKey = randomBytes(32);
const publicKey = publicKeyFromSeed(privateKey);

const request = {
  iss: "agent:requester-01",
  sub: "tool:process_payout",
  capabilities: ["tool:process_payout"],
  constraints: { max_calls: 1, max_amount_usd: 1000 },
  ttlSeconds: 30,
};

const policy = new IssuerPolicy([
  new Grant({
    iss: request.iss,
    sub: request.sub,
    capabilities: request.capabilities,
    maxTtlSeconds: 30,
    maxCalls: 1,
    maxAmountUsd: 1000,
  }),
]);

policy.check(request);
const token = issue({ privateKey, ...request });

const tracker = new UsageTracker();

const processPayout = guard(
  ({ destinationAccount, amountUsd }) => ({ destinationAccount, amountUsd, status: "sent" }),
  {
    capability: "tool:process_payout",
    publicKey,
    amountArg: "amountUsd",
    tracker,
  },
);

const receipt = useToken(token, () =>
  processPayout({ destinationAccount: "acct_123", amountUsd: 50 }),
);
```

`guard` binds the audience to the capability string. Pass `audience` when the token's `sub` is different. `guard` fails closed when it cannot enforce what the token declares:

- `max_calls`, `max_amount_usd`, or `rate_limit_per_min` with no `tracker` is rejected.
- `max_amount_usd` with no `amountArg` (or a missing, negative, non-finite or non-number amount) is rejected.
- `allowed_params` pins compare as JSON: `true` never matches `1`, and a missing argument never matches `null`.

Use one `UsageTracker` for every guard and verifier that can accept the same tokens. Two trackers keep two separate counts, so each would allow the full limit. `UsageTracker` is process-local; to share usage across processes, implement `checkAndRecord(claims, amount)` and `checkAndRecordChain(chain, amount)` over a shared store. Both must be atomic, complete synchronously, and throw to refuse: a tracker that returns a Promise is rejected, because the tool would otherwise run before the reservation settled. Pass `revocationStore` to `guard` or `verify` to reject revoked tokens (see below); its `isRevoked` must also answer synchronously. `leewaySeconds` is an integer from 0 to 2.

Wire-format constraint fields stay snake_case (`max_calls`, `max_amount_usd`, `rate_limit_per_min`, `allowed_params`). Grant fields on `Grant` are camelCase (`maxCalls`, `maxAmountUsd`, `maxTtlSeconds`).

## One-hop delegation

A parent token can name one worker in `dlg`. That worker calls `attenuate` once and receives a narrower child. The child cannot be delegated again. Presenting the parent itself to a tool fails with `DELEGATION_VIOLATION`.

Register the root key with `register` and the worker key with `registerHolder`. A holder key is not a root issuer.

```js
import { randomBytes } from "node:crypto";
import { KeyRegistry, attenuate, issue, publicKeyFromSeed, verify } from "swarmauth";

const rootKey = randomBytes(32);
const workerKey = randomBytes(32);

const parent = issue({
  privateKey: rootKey,
  iss: "agent:root",
  sub: "tool:process_payout",
  capabilities: ["tool:process_payout"],
  constraints: { max_calls: 1, max_amount_usd: 1000 },
  ttlSeconds: 30,
  dlg: "agent:worker",
});

const child = attenuate({
  privateKey: workerKey,
  parent,
  iss: "agent:worker",
  capabilities: ["tool:process_payout"],
  constraints: { max_calls: 1, max_amount_usd: 50 },
  ttlSeconds: 20,
});

const registry = new KeyRegistry();
registry.register("agent:root", publicKeyFromSeed(rootKey));
registry.registerHolder("agent:worker", publicKeyFromSeed(workerKey));

const claims = verify(child, { registry, audience: "tool:process_payout" });
```

The parent's `max_calls`, `max_amount_usd` and `rate_limit_per_min` are shared by every child minted from it. When the parent declares any of those limits, `verifyAndCheck` and `guard` charge each delegated call to both the child and the parent, atomically, so a worker cannot mint ten children to spend the parent's budget ten times. That needs a tracker with `checkAndRecordChain`, which `UsageTracker` has. A parent with none of those limits is not charged; only the child's own limits are checked.

`TokenIssuer` wraps a key and an optional `IssuerPolicy`, and refuses to `issue` or `attenuate` anything outside the policy.

## Revocation

```js
import { InMemoryDelegationRevocationStore, parse } from "swarmauth";

const store = new InMemoryDelegationRevocationStore();
const linked = attenuate({ privateKey: workerKey, parent, iss: "agent:worker", capabilities: ["tool:process_payout"], constraints: { max_calls: 1, max_amount_usd: 50 }, revocationStore: store });

const { iss, jti, exp } = parse(parent).claims;
store.revokeTree(iss, jti, { expiresAt: exp }); // revokes the parent and every linked child
verify(linked, { registry, revocationStore: store }); // throws TOKEN_REVOKED
```

A token is named by its issuer and `jti` together: `revoke(iss, jti, { expiresAt })`, `isRevoked(iss, jti)`, `revokeTree(iss, jti, { expiresAt })` and `link({ parentIss, parentJti, childIss, childJti, childExpiresAt })`. `attenuate` refuses a revoked parent and links the child when the store has `link`. `InMemoryRevocationStore` revokes single tokens. Both forget a revocation once the token has expired. `KeyRegistry` can also stop trusting a key at once with `revoke`, `revokeHolder` or `revokeIssuer`.

## Errors

Failures throw `SwarmAuthError`. `error.code` is one of:

`MALFORMED_TOKEN`, `INVALID_SIGNATURE`, `UNKNOWN_ISSUER`, `TOKEN_EXPIRED`, `TOKEN_NOT_YET_VALID`, `TOKEN_REVOKED`, `AUDIENCE_MISMATCH`, `CAPABILITY_VIOLATION`, `CONSTRAINT_VIOLATION`, `DELEGATION_VIOLATION`, `POLICY_VIOLATION`.

## Protocol

Claim layout, canonical JSON, and verification order are specified in [SPEC.md](https://github.com/waspdrey/swarmauth/blob/main/SPEC.md). The Python SDK is [swarmauth on PyPI](https://pypi.org/project/swarmauth/).

## OAuth RAR and issuer ceilings

`toAuthorizationDetails(claims)` publishes a verified token's grant as one
RFC 9396 `authorization_details` object (SPEC.md section 14), and
`fromAuthorizationDetails(value)` parses one back. A parsed object can be
registered as an issuer's ceiling; `verify` then rejects any token for that
issuer outside it with `POLICY_VIOLATION`:

```js
import { KeyRegistry, RAR_TYPE, fromAuthorizationDetails } from "swarmauth";

const registry = new KeyRegistry();
registry.register("agent:buyer", buyerPublicKey, {
  ceiling: fromAuthorizationDetails({
    type: RAR_TYPE,
    actions: ["payment:send"],
    limits: { max_amount: { currency: "USD", amount: "100.0" } },
  }),
});
```
