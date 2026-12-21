/**
 * Parity with the reference Python SDK: attenuation, strict claim parsing,
 * key rotation, strict parameter pins, issuer policy, and execution-boundary
 * enforcement with delegated (shared) usage accounting.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  ConstraintViolationError,
  DelegationError,
  Grant,
  InMemoryDelegationRevocationStore,
  InvalidSignatureError,
  IssuerPolicy,
  KeyPair,
  KeyRegistry,
  MalformedTokenError,
  PolicyViolationError,
  TokenIssuer,
  TokenExpiredError,
  TokenRevokedError,
  UnknownIssuerError,
  UsageTracker,
  attenuate,
  usageKey,
  b64urlEncode,
  buildToken,
  checkParams,
  issue,
  jsonValuesEqual,
  parse,
  verify,
  verifyAndCheck,
} from "../src/index.js";
import type { CapabilityClaims, Constraints, UsageRecorder } from "../src/index.js";
import { pythonFloatRepr } from "../src/canonicalJson.js";

const ROOT = "agent:root";
const WORKER = "agent:worker";
const TOOL = "tool:process_payout";

function nowSeconds(): number {
  return Math.floor(Date.now() / 1000);
}

async function delegation(parentConstraints: Constraints = {}) {
  const rootKeys = await KeyPair.generate();
  const workerKeys = await KeyPair.generate();
  const registry = new KeyRegistry();
  registry.register(ROOT, rootKeys.publicBytes);
  registry.registerHolder(WORKER, workerKeys.publicBytes);
  const parent = await issue({ issuerKeyPair: rootKeys, iss: ROOT, sub: TOOL, capabilities: [TOOL], constraints: parentConstraints, ttlSeconds: 30, dlg: WORKER });
  const child = (constraints: Constraints = parentConstraints, capabilities = [TOOL]) =>
    attenuate({ issuerKeyPair: workerKeys, parent, iss: WORKER, capabilities, constraints });
  return { rootKeys, workerKeys, registry, parent, child };
}

/** Sign an arbitrary payload, bypassing `issue`'s own validation, to check
 * what a verifier does with a token another implementation could produce. */
async function signRaw(keyPair: KeyPair, payload: unknown, header: unknown = { alg: "EdDSA", kid: keyPair.publicKeyId, typ: "JCT" }): Promise<string> {
  const enc = (value: unknown) => b64urlEncode(new TextEncoder().encode(JSON.stringify(value)));
  const signingInput = `${enc(header)}.${enc(payload)}`;
  const signature = await keyPair.sign(new TextEncoder().encode(signingInput));
  return `${signingInput}.${b64urlEncode(signature)}`;
}

function basePayload(): Record<string, unknown> {
  const now = nowSeconds();
  return {
    iss: ROOT,
    sub: TOOL,
    capabilities: [TOOL],
    constraints: { max_calls: null, max_amount_usd: null, rate_limit_per_min: null, allowed_params: {} },
    iat: now,
    exp: now + 10,
    jti: "raw-token",
  };
}

// --- canonical bytes ---------------------------------------------------------

test("pythonFloatRepr matches Python's repr(float)", () => {
  const cases: Array<[number, string]> = [
    [5, "5.0"],
    [1000, "1000.0"],
    [250.5, "250.5"],
    [0.1, "0.1"],
    [0, "0.0"],
    [0.0001, "0.0001"],
    [0.00001, "1e-05"],
    [1e16, "1e+16"],
    [123456789012345680, "1.2345678901234568e+17"],
    [9999999999999998, "9999999999999998.0"],
    [1.5e-7, "1.5e-07"],
  ];
  for (const [value, expected] of cases) assert.equal(pythonFloatRepr(value), expected, String(value));
});

test("a whole-number maxAmountUsd is signed as a float, byte-identical to Python", async () => {
  const keys = await KeyPair.generate();
  const token = await issue({ issuerKeyPair: keys, iss: ROOT, sub: TOOL, capabilities: [TOOL], constraints: { maxAmountUsd: 1000 } });
  const payload = new TextDecoder().decode(Buffer.from(token.split(".")[1] as string, "base64url"));
  assert.match(payload, /"max_amount_usd":1000\.0,/);
  assert.equal((await verify(token, { issuerPublicKey: keys.publicBytes })).constraints.maxAmountUsd, 1000);
});

test("non-BMP characters are signed as both escaped surrogate halves, like Python", async () => {
  const keys = await KeyPair.generate();
  const token = await issue({ issuerKeyPair: keys, iss: "agent:\u{1F600}\u00e9\x7f", sub: TOOL, capabilities: [TOOL] });
  const payload = new TextDecoder().decode(Buffer.from(token.split(".")[1] as string, "base64url"));
  assert.ok(payload.includes('"iss":"agent:\\ud83d\\ude00\\u00e9\\u007f"'), payload);
  assert.equal((await verify(token, { issuerPublicKey: keys.publicBytes })).iss, "agent:\u{1F600}\u00e9\x7f");
});

test("re-signing each root vector from its claims reproduces the token byte for byte", async () => {
  const vectorsPath = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "spec", "test-vectors", "vectors.json");
  const data = JSON.parse(readFileSync(vectorsPath, "utf8"));
  const keyPair = await KeyPair.fromPrivateBytes(Buffer.from(data.issuer_private_key_seed_hex, "hex"));
  const names = ["minimal_valid", "full_constraints_and_wildcard", "whole_number_amount_signs_as_float", "non_ascii_text_and_boolean_pin"];
  for (const name of names) {
    const vector = data.vectors.find((v: { name: string }) => v.name === name);
    assert.ok(vector, name);
    const c = vector.claims;
    const claims: CapabilityClaims = {
      iss: c.iss,
      sub: c.sub,
      capabilities: c.capabilities,
      constraints: {
        maxCalls: c.constraints.max_calls,
        maxAmountUsd: c.constraints.max_amount_usd,
        rateLimitPerMin: c.constraints.rate_limit_per_min,
        allowedParams: c.constraints.allowed_params,
      },
      iat: c.iat,
      exp: c.exp,
      jti: c.jti,
    };
    assert.equal(await buildToken(keyPair, claims), vector.token, name);
  }
});

// --- delegation ----------------------------------------------------------------

test("attenuate mints a child that verifies through the registry", async () => {
  const { registry, child } = await delegation({ maxCalls: 2 });
  const claims = await verify(await child({ maxCalls: 1 }), { registry, audience: TOOL });
  assert.equal(claims.iss, WORKER);
  assert.equal(claims.constraints.maxCalls, 1);
});

test("a token issued with dlg is not an execution credential", async () => {
  const { registry, parent } = await delegation();
  await assert.rejects(verify(parent, { registry }), DelegationError);
});

test("attenuate refuses to widen the parent", async () => {
  const { child } = await delegation({ maxCalls: 1, allowedParams: { account: "acct_1" } });
  await assert.rejects(child({ maxCalls: 2, allowedParams: { account: "acct_1" } }), DelegationError);
  await assert.rejects(child({ maxCalls: 1 }), DelegationError);
  await assert.rejects(child({ maxCalls: 1, allowedParams: { account: "acct_1" } }, ["tool:other"]), DelegationError);
});

test("attenuate refuses a delegate the parent did not name", async () => {
  const { workerKeys, parent } = await delegation();
  await assert.rejects(attenuate({ issuerKeyPair: workerKeys, parent, iss: "agent:intruder", capabilities: [TOOL] }), DelegationError);
});

test("attenuate links children so revoking the parent tree revokes them", async () => {
  const { registry, workerKeys, parent } = await delegation();
  const store = new InMemoryDelegationRevocationStore();
  const child = await attenuate({ issuerKeyPair: workerKeys, parent, iss: WORKER, capabilities: [TOOL], revocationStore: store });
  const childClaims = parse(child).claims;
  const parentClaims = parse(parent).claims;
  store.revokeTree(parentClaims.iss, parentClaims.jti, { expiresAt: parentClaims.exp });
  assert.equal(store.isRevoked(childClaims.iss, childClaims.jti), true);
  await assert.rejects(verify(child, { registry, revocationStore: store }), TokenRevokedError);
  await assert.rejects(
    attenuate({ issuerKeyPair: workerKeys, parent, iss: WORKER, capabilities: [TOOL], revocationStore: store }),
    TokenRevokedError,
  );
});

// --- strict parsing --------------------------------------------------------------

test("claims outside the schema are malformed, as in the reference SDK", async () => {
  const keys = await KeyPair.generate();
  const bad: Array<[string, (p: Record<string, unknown>) => void]> = [
    ["unknown claim", (p) => (p.role = "admin")],
    ["unknown constraint", (p) => ((p.constraints as Record<string, unknown>).max_bytes = 5)],
    ["fractional iat", (p) => (p.iat = (p.iat as number) + 0.5)],
    ["string exp", (p) => (p.exp = String(p.exp))],
    ["zero max_calls", (p) => ((p.constraints as Record<string, unknown>).max_calls = 0)],
    ["string max_calls", (p) => ((p.constraints as Record<string, unknown>).max_calls = "3")],
    ["fractional rate limit", (p) => ((p.constraints as Record<string, unknown>).rate_limit_per_min = 1.5)],
    ["negative amount", (p) => ((p.constraints as Record<string, unknown>).max_amount_usd = -1)],
    ["array allowed_params", (p) => ((p.constraints as Record<string, unknown>).allowed_params = [])],
    ["array constraints", (p) => (p.constraints = [])],
    ["empty dlg", (p) => (p.dlg = "")],
  ];
  for (const [name, mutate] of bad) {
    const payload = basePayload();
    mutate(payload);
    const token = await signRaw(keys, payload);
    await assert.rejects(verify(token, { issuerPublicKey: keys.publicBytes }), MalformedTokenError, name);
  }
});

test("a header that is not an object, or a non-base64url signature, is malformed", async () => {
  const keys = await KeyPair.generate();
  await assert.rejects(verify(await signRaw(keys, basePayload(), ["EdDSA"]), { issuerPublicKey: keys.publicBytes }), MalformedTokenError);
  const token = await signRaw(keys, basePayload());
  const [h, p, s] = token.split(".") as [string, string, string];
  for (const bad of [`${h}.${p}.${s.slice(0, -1)}*`, `${h}.${p}==.${s}`, `${h}.${p}.${s}=`]) {
    await assert.rejects(verify(bad, { issuerPublicKey: keys.publicBytes }), MalformedTokenError, bad);
  }
});

test("issue validates its input instead of signing nonsense", async () => {
  const keys = await KeyPair.generate();
  const base = { issuerKeyPair: keys, iss: ROOT, sub: TOOL, capabilities: [TOOL] };
  await assert.rejects(issue({ ...base, constraints: { maxCalls: 0 } }), RangeError);
  await assert.rejects(issue({ ...base, constraints: { maxAmountUsd: Number.NaN } }), RangeError);
  await assert.rejects(issue({ ...base, constraints: { maxCalls: 1, maxcalls: 2 } as Constraints }), TypeError);
  await assert.rejects(issue({ ...base, constraints: { allowedParams: { x: undefined } } as unknown as Constraints }), TypeError);
  await assert.rejects(issue({ ...base, capabilities: [""] }), TypeError);
  await assert.rejects(issue({ ...base, iss: "" }), TypeError);
});

test("leewaySeconds outside 0..2 is refused", async () => {
  const keys = await KeyPair.generate();
  const token = await issue({ issuerKeyPair: keys, iss: ROOT, sub: TOOL, capabilities: [TOOL] });
  await assert.rejects(verify(token, { issuerPublicKey: keys.publicBytes, leewaySeconds: -1 }), RangeError);
  await assert.rejects(verify(token, { issuerPublicKey: keys.publicBytes, leewaySeconds: 3 }), RangeError);
  await verify(token, { issuerPublicKey: keys.publicBytes, leewaySeconds: 0 });
});

// --- key registry ------------------------------------------------------------------

test("KeyRegistry rotation keeps the old key until it is revoked", async () => {
  const oldKeys = await KeyPair.generate();
  const newKeys = await KeyPair.generate();
  const registry = new KeyRegistry();
  registry.register(ROOT, oldKeys.publicBytes);
  registry.register(ROOT, newKeys.publicBytes, { rotate: true });
  const oldToken = await issue({ issuerKeyPair: oldKeys, iss: ROOT, sub: TOOL, capabilities: [TOOL] });
  const newToken = await issue({ issuerKeyPair: newKeys, iss: ROOT, sub: TOOL, capabilities: [TOOL] });
  await verify(oldToken, { registry });
  await verify(newToken, { registry });
  registry.revoke(ROOT, oldKeys.publicBytes);
  await assert.rejects(verify(oldToken, { registry }), InvalidSignatureError);
  await verify(newToken, { registry });
  registry.revokeIssuer(ROOT);
  await assert.rejects(verify(newToken, { registry }), UnknownIssuerError);
});

test("registering without rotate replaces the issuer's keys", async () => {
  const first = await KeyPair.generate();
  const second = await KeyPair.generate();
  const registry = new KeyRegistry();
  registry.register(ROOT, first.publicBytes);
  registry.register(ROOT, second.publicBytes);
  const token = await issue({ issuerKeyPair: first, iss: ROOT, sub: TOOL, capabilities: [TOOL] });
  await assert.rejects(verify(token, { registry }), InvalidSignatureError);
});

// --- strict pins ---------------------------------------------------------------------

test("checkParams keeps JSON types apart and ignores object key order", () => {
  const claims = { constraints: { allowedParams: { flag: true, missing: null, route: { a: 1, b: [1, 2] } } } } as unknown as CapabilityClaims;
  checkParams(claims, { flag: true, missing: null, route: { b: [1, 2], a: 1 } });
  assert.throws(() => checkParams(claims, { flag: 1, missing: null, route: { a: 1, b: [1, 2] } }), ConstraintViolationError);
  assert.throws(() => checkParams(claims, { flag: true, route: { a: 1, b: [1, 2] } }), ConstraintViolationError);
  assert.throws(() => checkParams(claims, { flag: true, missing: null, route: { a: 1, b: [1, 2], c: 3 } }), ConstraintViolationError);
  assert.equal(jsonValuesEqual("1", 1), false);
  assert.equal(jsonValuesEqual([], {}), false);
});

// --- issuer policy -----------------------------------------------------------------

test("TokenIssuer refuses anything outside its policy", async () => {
  const keys = await KeyPair.generate();
  const policy = new IssuerPolicy([
    new Grant({ iss: ROOT, sub: TOOL, capabilities: ["tool:*"], maxTtlSeconds: 20, maxAmountUsd: 100, delegates: [WORKER], pinnedParams: { account: "acct_1" } }),
  ]);
  const issuer = new TokenIssuer(keys, policy);
  const ok = { iss: ROOT, sub: TOOL, capabilities: [TOOL], constraints: { maxAmountUsd: 50, allowedParams: { account: "acct_1" } } };
  await issuer.issue(ok);
  await assert.rejects(issuer.issue({ ...ok, sub: "tool:other" }), PolicyViolationError);
  await assert.rejects(issuer.issue({ ...ok, ttlSeconds: 30 }), PolicyViolationError);
  await assert.rejects(issuer.issue({ ...ok, constraints: { allowedParams: { account: "acct_1" } } }), PolicyViolationError);
  await assert.rejects(issuer.issue({ ...ok, constraints: { maxAmountUsd: 50, allowedParams: { account: "acct_2" } } }), PolicyViolationError);
  await assert.rejects(issuer.issue({ ...ok, dlg: "agent:intruder" }), PolicyViolationError);
  await issuer.issue({ ...ok, dlg: WORKER });
  assert.throws(() => new Grant({ iss: ROOT, sub: TOOL, capabilities: [TOOL], maxCalls: 0 }), RangeError);
});

// --- execution boundary ------------------------------------------------------------

test("siblings share the parent's call allowance", async () => {
  const { registry, child } = await delegation({ maxCalls: 1 });
  const tracker = new UsageTracker();
  await verifyAndCheck(await child({ maxCalls: 1 }), { registry, audience: TOOL, requiredCapability: TOOL, tracker });
  await assert.rejects(
    verifyAndCheck(await child({ maxCalls: 1 }), { registry, audience: TOOL, requiredCapability: TOOL, tracker }),
    ConstraintViolationError,
  );
});

test("siblings share the parent's budget, and a denied call charges nothing", async () => {
  const { registry, child } = await delegation({ maxAmountUsd: 100 });
  const tracker = new UsageTracker();
  const opts = { registry, audience: TOOL, requiredCapability: TOOL, tracker };
  await verifyAndCheck(await child({ maxAmountUsd: 100 }), { ...opts, amount: 70 });
  await assert.rejects(verifyAndCheck(await child({ maxAmountUsd: 100 }), { ...opts, amount: 70 }), ConstraintViolationError);
  await verifyAndCheck(await child({ maxAmountUsd: 100 }), { ...opts, amount: 30 });
});

test("usage records are bound to the issuer, so a copied jti spends nothing of another grant", async () => {
  const keys = await KeyPair.generate();
  const victim = parse(
    await issue({ issuerKeyPair: keys, iss: ROOT, sub: TOOL, capabilities: [TOOL], constraints: { maxCalls: 1 }, dlg: WORKER }),
  ).claims;
  const otherParent: CapabilityClaims = { ...victim, jti: "other-grant", constraints: { ...victim.constraints, maxCalls: 5 } };
  const forged: CapabilityClaims = { ...victim, iss: "agent:mallory", dlg: undefined, constraints: { ...victim.constraints, maxCalls: 5 } };
  assert.notEqual(usageKey(forged), usageKey(victim));
  assert.notEqual(usageKey({ ...victim, iss: "a", jti: `b:${victim.jti}` }), usageKey({ ...victim, iss: "a:b" }));
  const tracker = new UsageTracker();
  tracker.checkAndRecordChain([otherParent, forged]);
  tracker.checkAndRecord(victim);
  assert.throws(() => tracker.checkAndRecord(victim), ConstraintViolationError);
});

test("parent limits need a chain-capable tracker", async () => {
  const { registry, child } = await delegation({ maxCalls: 1 });
  const token = await child({ maxCalls: 1 });
  await assert.rejects(verifyAndCheck(token, { registry }), ConstraintViolationError);
  const legacy: UsageRecorder = { checkAndRecord() {} };
  await assert.rejects(verifyAndCheck(token, { registry, tracker: legacy }), ConstraintViolationError);
});

test("verifyAndCheck fails closed when it cannot enforce a limit", async () => {
  const keys = await KeyPair.generate();
  const issuerPublicKey = keys.publicBytes;
  const budgeted = await issue({ issuerKeyPair: keys, iss: ROOT, sub: TOOL, capabilities: [TOOL], constraints: { maxAmountUsd: 10 } });
  await assert.rejects(verifyAndCheck(budgeted, { issuerPublicKey, tracker: new UsageTracker() }), ConstraintViolationError);
  for (const amount of [Number.NaN, Number.POSITIVE_INFINITY, -1, true as unknown as number, "5" as unknown as number]) {
    await assert.rejects(verifyAndCheck(budgeted, { issuerPublicKey, tracker: new UsageTracker(), amount }), ConstraintViolationError);
  }
  const pinned = await issue({ issuerKeyPair: keys, iss: ROOT, sub: TOOL, capabilities: [TOOL], constraints: { allowedParams: { account: "acct_1" } } });
  await assert.rejects(verifyAndCheck(pinned, { issuerPublicKey }), ConstraintViolationError);
  await verifyAndCheck(pinned, { issuerPublicKey, params: { account: "acct_1" } });
  const capped = await issue({ issuerKeyPair: keys, iss: ROOT, sub: TOOL, capabilities: [TOOL], constraints: { maxCalls: 1 } });
  await assert.rejects(verifyAndCheck(capped, { issuerPublicKey }), ConstraintViolationError);
  const tracker = new UsageTracker();
  await verifyAndCheck(capped, { issuerPublicKey, tracker });
  await assert.rejects(verifyAndCheck(capped, { issuerPublicKey, tracker }), ConstraintViolationError);
});

test("TokenIssuer.attenuate signs from the parent its policy checked", async () => {
  const { workerKeys, parent } = await delegation();
  const other = await delegation();
  const issuer = new TokenIssuer(workerKeys);
  const request = { iss: WORKER, capabilities: [TOOL], parent: other.parent } as unknown as Parameters<TokenIssuer["attenuate"]>[1];
  const child = await issuer.attenuate(parent, request);
  assert.equal(parse(child).claims.prf, parent);
});

test("verify re-checks lifetime after a slow revocation lookup", async (t) => {
  const keys = await KeyPair.generate();
  t.mock.timers.enable({ apis: ["Date"], now: 1_000_000 * 1000 });
  const token = await issue({ issuerKeyPair: keys, iss: ROOT, sub: TOOL, capabilities: [TOOL], ttlSeconds: 5 });
  const slowStore = {
    revoke() {},
    isRevoked() {
      t.mock.timers.setTime((1_000_005 + 3) * 1000); // past exp + leeway by the time it answers
      return Promise.resolve(false);
    },
  };
  await assert.rejects(verify(token, { issuerPublicKey: keys.publicBytes, revocationStore: slowStore }), TokenExpiredError);
});

test("TokenIssuer.attenuate signs the snapshot its policy checked", async (t) => {
  const { workerKeys, parent } = await delegation({ maxCalls: 5 });
  const policy = new IssuerPolicy([new Grant({ iss: WORKER, sub: TOOL, capabilities: [TOOL], maxCalls: 1 })]);
  const issuer = new TokenIssuer(workerKeys, policy);
  const request = { iss: WORKER, capabilities: [TOOL], constraints: { maxCalls: 1 } as Constraints, revocationStore: {
    revoke() {},
    isRevoked() {
      request.constraints.maxCalls = 5; // mutate while attenuate awaits
      return Promise.resolve(false);
    },
  } };
  const child = await issuer.attenuate(parent, request);
  assert.equal(parse(child).claims.constraints.maxCalls, 1);
  void t;
});

test("TokenIssuer keeps limits declared as getters on a class instance", async () => {
  const { workerKeys, parent } = await delegation({ maxCalls: 5 });
  class Limits {
    get maxCalls(): number {
      return 1;
    }
  }
  const limits = new Limits() as unknown as Constraints;
  const issuer = new TokenIssuer(workerKeys);
  const child = await issuer.attenuate(parent, { iss: WORKER, capabilities: [TOOL], constraints: limits });
  assert.equal(parse(child).claims.constraints.maxCalls, 1);
  const keys = await KeyPair.generate();
  const root = await new TokenIssuer(keys).issue({ iss: ROOT, sub: TOOL, capabilities: [TOOL], constraints: limits });
  assert.equal(parse(root).claims.constraints.maxCalls, 1);
  await assert.rejects(
    new TokenIssuer(keys).issue({ iss: ROOT, sub: TOOL, capabilities: [TOOL], constraints: { maxCals: 1 } as unknown as Constraints }),
    TypeError,
  );
  const protoKey = JSON.parse('{"__proto__":null}') as Constraints;
  await assert.rejects(new TokenIssuer(keys).issue({ iss: ROOT, sub: TOOL, capabilities: [TOOL], constraints: protoKey }), TypeError);
  await assert.rejects(issuer.attenuate(parent, { iss: WORKER, capabilities: [TOOL], constraints: protoKey }), TypeError);
});

test("attenuate refuses a child that expired while it was being linked", async (t) => {
  const { workerKeys, parent } = await delegation();
  const start = parse(parent).claims.iat;
  t.mock.timers.enable({ apis: ["Date"], now: start * 1000 });
  const slowStore = {
    revoke() {},
    isRevoked: () => false,
    revokeTree() {},
    link() {
      t.mock.timers.setTime((start + 6) * 1000);
      return Promise.resolve();
    },
  };
  await assert.rejects(
    attenuate({ issuerKeyPair: workerKeys, parent, iss: WORKER, capabilities: [TOOL], ttlSeconds: 5, revocationStore: slowStore }),
    TokenExpiredError,
  );
});

test("verifyAndCheck re-checks lifetime after a slow tracker", async (t) => {
  const keys = await KeyPair.generate();
  t.mock.timers.enable({ apis: ["Date"], now: 2_000_000 * 1000 });
  const token = await issue({ issuerKeyPair: keys, iss: ROOT, sub: TOOL, capabilities: [TOOL], ttlSeconds: 5, constraints: { maxCalls: 1 } });
  const slowTracker: UsageRecorder = {
    checkAndRecord() {
      t.mock.timers.setTime((2_000_005 + 3) * 1000);
      return Promise.resolve();
    },
  };
  await assert.rejects(verifyAndCheck(token, { issuerPublicKey: keys.publicBytes, tracker: slowTracker }), TokenExpiredError);
});
