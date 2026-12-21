import assert from "node:assert/strict";
import test from "node:test";

import {
  Grant,
  InMemoryDelegationRevocationStore,
  InMemoryRevocationStore,
  IssuerPolicy,
  KeyRegistry,
  TokenIssuer,
  UsageTracker,
  attenuate,
  usageKey,
  b64urlEncode,
  canonicalJson,
  guard,
  issue,
  jsonValuesEqual,
  parse,
  publicKeyFromSeed,
  tokenKey,
  pythonFloatRepr,
  verify,
  verifyAndCheck,
} from "../src/index.js";
import { sign, createPrivateKey } from "node:crypto";

const ROOT = "agent:root";
const WORKER = "agent:worker";
const TOOL = "tool:pay";
const rootSeed = Buffer.alloc(32, 1);
const workerSeed = Buffer.alloc(32, 2);
const code = (expected) => (error) => error.code === expected;

function delegation(parentConstraints = {}) {
  const registry = new KeyRegistry();
  registry.register(ROOT, publicKeyFromSeed(rootSeed));
  registry.registerHolder(WORKER, publicKeyFromSeed(workerSeed));
  const parent = issue({ privateKey: rootSeed, iss: ROOT, sub: TOOL, capabilities: [TOOL], constraints: parentConstraints, ttlSeconds: 30, dlg: WORKER });
  const child = (constraints = parentConstraints, extra = {}) =>
    attenuate({ privateKey: workerSeed, parent, iss: WORKER, capabilities: [TOOL], constraints, ...extra });
  return { registry, parent, child };
}

function signRaw(seed, payload, header) {
  const kid = b64urlEncode(publicKeyFromSeed(seed));
  const enc = (value) => b64urlEncode(Buffer.from(JSON.stringify(value)));
  const signingInput = `${enc(header ?? { alg: "EdDSA", kid, typ: "JCT" })}.${enc(payload)}`;
  const key = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]), format: "der", type: "pkcs8" });
  return `${signingInput}.${b64urlEncode(sign(null, Buffer.from(signingInput), key))}`;
}

function basePayload() {
  const now = Math.floor(Date.now() / 1000);
  return {
    iss: ROOT,
    sub: TOOL,
    capabilities: [TOOL],
    constraints: { max_calls: null, max_amount_usd: null, rate_limit_per_min: null, allowed_params: {} },
    iat: now,
    exp: now + 10,
    jti: "raw",
  };
}

test("canonical JSON matches Python json.dumps(ensure_ascii=True)", () => {
  assert.equal(canonicalJson({ b: true, a: "\x7f\u00e9\u{1F600}" }), '{"a":"\\u007f\\u00e9\\ud83d\\ude00","b":true}');
  for (const [value, expected] of [[5, "5.0"], [0.00001, "1e-05"], [1e16, "1e+16"], [250.5, "250.5"]]) {
    assert.equal(pythonFloatRepr(value), expected);
  }
});

test("a boolean pin can be issued and must match exactly", () => {
  const publicKey = publicKeyFromSeed(rootSeed);
  const token = issue({ privateKey: rootSeed, iss: ROOT, sub: TOOL, capabilities: [TOOL], constraints: { allowed_params: { dry_run: true } } });
  verifyAndCheck(token, { publicKey, params: { dry_run: true } });
  assert.throws(() => verifyAndCheck(token, { publicKey, params: { dry_run: 1 } }), code("CONSTRAINT_VIOLATION"));
  assert.throws(() => verifyAndCheck(token, { publicKey, params: {} }), code("CONSTRAINT_VIOLATION"));
  assert.throws(() => verifyAndCheck(token, { publicKey }), code("CONSTRAINT_VIOLATION"));
  assert.equal(jsonValuesEqual({ a: 1, b: [2] }, { b: [2], a: 1 }), true);
});

test("object pins compare structurally", () => {
  const publicKey = publicKeyFromSeed(rootSeed);
  const token = issue({ privateKey: rootSeed, iss: ROOT, sub: TOOL, capabilities: [TOOL], constraints: { allowed_params: { route: { to: "acct_1", via: ["x"] } } } });
  verifyAndCheck(token, { publicKey, params: { route: { via: ["x"], to: "acct_1" } } });
});

test("claims outside the schema are malformed", () => {
  const publicKey = publicKeyFromSeed(rootSeed);
  const mutations = [
    (p) => (p.role = "admin"),
    (p) => (p.constraints.max_bytes = 1),
    (p) => (p.iat += 0.5),
    (p) => (p.exp = String(p.exp)),
    (p) => (p.constraints.max_calls = 0),
    (p) => (p.constraints.max_calls = "3"),
    (p) => (p.constraints.max_amount_usd = -1),
    (p) => (p.constraints.allowed_params = []),
    (p) => (p.capabilities = [""]),
    (p) => (p.dlg = ""),
  ];
  for (const mutate of mutations) {
    const payload = basePayload();
    mutate(payload);
    assert.throws(() => verify(signRaw(rootSeed, payload), { publicKey }), code("MALFORMED_TOKEN"), String(mutate));
  }
  assert.throws(() => verify(signRaw(rootSeed, basePayload(), ["EdDSA"]), { publicKey }), code("MALFORMED_TOKEN"));
  const [h, p, s] = signRaw(rootSeed, basePayload()).split(".");
  for (const bad of [`${h}.${p}.${s.slice(0, -1)}*`, `${h}.${p}==.${s}`]) {
    assert.throws(() => verify(bad, { publicKey }), code("MALFORMED_TOKEN"), bad);
  }
});

test("issue refuses invalid constraints", () => {
  const base = { privateKey: rootSeed, iss: ROOT, sub: TOOL, capabilities: [TOOL] };
  assert.throws(() => issue({ ...base, constraints: { max_calls: 0 } }), TypeError);
  assert.throws(() => issue({ ...base, constraints: { maxCalls: 1 } }), TypeError);
  assert.throws(() => issue({ ...base, capabilities: [] }), TypeError);
});

test("siblings share the parent's call allowance", () => {
  const { registry, child } = delegation({ max_calls: 1 });
  const tracker = new UsageTracker();
  verifyAndCheck(child({ max_calls: 1 }), { registry, audience: TOOL, requiredCapability: TOOL, tracker });
  assert.throws(
    () => verifyAndCheck(child({ max_calls: 1 }), { registry, audience: TOOL, requiredCapability: TOOL, tracker }),
    code("CONSTRAINT_VIOLATION"),
  );
});

test("usage records are bound to the issuer, so a copied jti spends nothing of another grant", () => {
  const victim = parse(issue({ privateKey: rootSeed, iss: ROOT, sub: TOOL, capabilities: [TOOL], constraints: { max_calls: 1 }, dlg: WORKER })).claims;
  const otherParent = { ...victim, jti: "other-grant", constraints: { max_calls: 5 } };
  const forged = { ...victim, iss: "agent:mallory", dlg: undefined, constraints: { max_calls: 5 } };
  assert.notEqual(usageKey(forged), usageKey(victim));
  assert.notEqual(usageKey({ ...victim, iss: "a", jti: `b:${victim.jti}` }), usageKey({ ...victim, iss: "a:b" }));
  const tracker = new UsageTracker();
  tracker.checkAndRecordChain([otherParent, forged]);
  tracker.checkAndRecord(victim);
  assert.throws(() => tracker.checkAndRecord(victim), code("CONSTRAINT_VIOLATION"));
});

test("siblings share the parent's budget, and a denied call charges nothing", () => {
  const { registry, child } = delegation({ max_amount_usd: 100 });
  const tracker = new UsageTracker();
  verifyAndCheck(child({ max_amount_usd: 100 }), { registry, tracker, amount: 70 });
  assert.throws(() => verifyAndCheck(child({ max_amount_usd: 100 }), { registry, tracker, amount: 70 }), code("CONSTRAINT_VIOLATION"));
  verifyAndCheck(child({ max_amount_usd: 100 }), { registry, tracker, amount: 30 });
});

test("parent limits need a chain-capable tracker", () => {
  const { registry, child } = delegation({ max_calls: 1 });
  const token = child({ max_calls: 1 });
  assert.throws(() => verifyAndCheck(token, { registry }), code("CONSTRAINT_VIOLATION"));
  assert.throws(() => verifyAndCheck(token, { registry, tracker: { checkAndRecord() {} } }), code("CONSTRAINT_VIOLATION"));
});

test("budgets fail closed on a missing or invalid amount", () => {
  const publicKey = publicKeyFromSeed(rootSeed);
  const token = issue({ privateKey: rootSeed, iss: ROOT, sub: TOOL, capabilities: [TOOL], constraints: { max_amount_usd: 10 } });
  assert.throws(() => verifyAndCheck(token, { publicKey, tracker: new UsageTracker() }), code("CONSTRAINT_VIOLATION"));
  for (const amount of [Number.NaN, Infinity, -1, true, "5"]) {
    assert.throws(() => verifyAndCheck(token, { publicKey, tracker: new UsageTracker(), amount }), code("CONSTRAINT_VIOLATION"), String(amount));
  }
  const pay = guard(() => "sent", { capability: TOOL, publicKey, tracker: new UsageTracker() });
  assert.throws(() => pay({ token, to: "acct_1" }), code("CONSTRAINT_VIOLATION"));
});

test("guard forwards the revocation store", () => {
  const publicKey = publicKeyFromSeed(rootSeed);
  const store = new InMemoryRevocationStore();
  const token = issue({ privateKey: rootSeed, iss: ROOT, sub: TOOL, capabilities: [TOOL] });
  const pay = guard(() => "sent", { capability: TOOL, publicKey, revocationStore: store });
  assert.equal(pay({ token }), "sent");
  const { jti, exp } = parse(token).claims;
  store.revoke(ROOT, jti, { expiresAt: exp });
  assert.throws(() => pay({ token }), code("TOKEN_REVOKED"));
});

test("attenuate links children for cascading revocation and refuses a revoked parent", () => {
  const { registry, parent } = delegation();
  const store = new InMemoryDelegationRevocationStore();
  const child = attenuate({ privateKey: workerSeed, parent, iss: WORKER, capabilities: [TOOL], revocationStore: store });
  const p = parse(parent).claims;
  store.revokeTree(p.iss, p.jti, { expiresAt: p.exp });
  assert.equal(store.isRevoked(WORKER, parse(child).claims.jti), true);
  assert.throws(() => verify(child, { registry, revocationStore: store }), code("TOKEN_REVOKED"));
  assert.throws(() => attenuate({ privateKey: workerSeed, parent, iss: WORKER, capabilities: [TOOL], revocationStore: store }), code("TOKEN_REVOKED"));
});

test("revocations are bound to the issuer, so a copied jti is not revoked with it", () => {
  const exp = Math.floor(Date.now() / 1000) + 30;
  const store = new InMemoryDelegationRevocationStore();
  store.link({ parentIss: ROOT, parentJti: "mallory-grant", childIss: "agent:mallory", childJti: "victim-jti", childExpiresAt: exp });
  store.revoke("agent:mallory", "victim-jti", { expiresAt: exp });
  store.revokeTree(ROOT, "mallory-grant", { expiresAt: exp });
  assert.equal(store.isRevoked("agent:mallory", "victim-jti"), true);
  assert.equal(store.isRevoked(ROOT, "victim-jti"), false);
  assert.notEqual(tokenKey("a", "b:c"), tokenKey("a:b", "c"));
  assert.throws(() => store.revoke("jti-1", { expiresAt: exp }), TypeError);
  assert.throws(() => store.link("parent", "child", { childExpiresAt: exp }), TypeError);
  assert.throws(() => store.isRevoked("", "jti-1"), TypeError);
});

test("token keys count UTF-8 bytes like every SDK", () => {
  // 12 code points, 13 UTF-16 units, 16 UTF-8 bytes: the spec fixes bytes.
  assert.equal(tokenKey("agent:café-🐝", "j1"), "16:agent:café-🐝:j1");
  assert.equal(usageKey({ iss: "agent:café-🐝", jti: "j1" }), "16:agent:café-🐝:j1");
});

test("verify refuses a store written for the old isRevoked(jti) API", () => {
  const publicKey = publicKeyFromSeed(rootSeed);
  const token = issue({ privateKey: rootSeed, iss: ROOT, sub: TOOL, capabilities: [TOOL] });
  const legacy = { revoke() {}, isRevoked(jti) { return jti === "never"; } };
  assert.throws(() => verify(token, { publicKey, revocationStore: legacy }), TypeError);
});

test("KeyRegistry revocation", () => {
  const registry = new KeyRegistry();
  const oldSeed = Buffer.alloc(32, 3);
  registry.register(ROOT, publicKeyFromSeed(oldSeed));
  registry.register(ROOT, publicKeyFromSeed(rootSeed), { rotate: true });
  const oldToken = issue({ privateKey: oldSeed, iss: ROOT, sub: TOOL, capabilities: [TOOL] });
  verify(oldToken, { registry });
  registry.revoke(ROOT, publicKeyFromSeed(oldSeed));
  assert.throws(() => verify(oldToken, { registry }), code("INVALID_SIGNATURE"));
  registry.revokeIssuer(ROOT);
  assert.throws(() => verify(oldToken, { registry }), code("UNKNOWN_ISSUER"));
});

test("leewaySeconds is bounded to 0..2", () => {
  const publicKey = publicKeyFromSeed(rootSeed);
  const token = issue({ privateKey: rootSeed, iss: ROOT, sub: TOOL, capabilities: [TOOL] });
  assert.throws(() => verify(token, { publicKey, leewaySeconds: -1 }), RangeError);
  assert.throws(() => verify(token, { publicKey, leewaySeconds: 3 }), RangeError);
  verify(token, { publicKey, leewaySeconds: 0 });
});

test("a revocation holds through the leeway after exp", () => {
  const publicKey = publicKeyFromSeed(rootSeed);
  const token = issue({ privateKey: rootSeed, iss: ROOT, sub: TOOL, capabilities: [TOOL] });
  const { jti, exp } = parse(token).claims;
  let clock = exp - 5;
  const store = new InMemoryRevocationStore({ now: () => clock });
  store.revoke(ROOT, jti, { expiresAt: exp });
  clock = exp + 2.9;
  assert.equal(store.isRevoked(ROOT, jti), true);
  assert.throws(() => verify(token, { publicKey, revocationStore: store, now: exp + 2 }), code("TOKEN_REVOKED"));
  clock = exp + 3;
  assert.equal(store.isRevoked(ROOT, jti), false);
});

test("attenuate refuses a child that expired while a store hook ran", () => {
  const { parent } = delegation();
  const realNow = Date.now;
  const slowStore = {
    isRevoked: () => false,
    link({ childExpiresAt }) {
      Date.now = () => (childExpiresAt + 1) * 1000;
    },
  };
  try {
    assert.throws(
      () => attenuate({ privateKey: workerSeed, parent, iss: WORKER, capabilities: [TOOL], ttlSeconds: 5, revocationStore: slowStore }),
      code("TOKEN_EXPIRED"),
    );
  } finally {
    Date.now = realNow;
  }
  attenuate({ privateKey: workerSeed, parent, iss: WORKER, capabilities: [TOOL], revocationStore: { isRevoked: () => false, link() {} } });
});

test("verify rechecks the lifetime after a slow revocation lookup", () => {
  const publicKey = publicKeyFromSeed(rootSeed);
  const token = issue({ privateKey: rootSeed, iss: ROOT, sub: TOOL, capabilities: [TOOL] });
  const { exp } = parse(token).claims;
  const realNow = Date.now;
  const slowStore = {
    isRevoked() {
      Date.now = () => (exp + 3) * 1000;
      return false;
    },
  };
  try {
    assert.throws(() => verify(token, { publicKey, revocationStore: slowStore }), code("TOKEN_EXPIRED"));
  } finally {
    Date.now = realNow;
  }
  verify(token, { publicKey, revocationStore: { isRevoked: () => false } });
});

test("asynchronous trackers and revocation stores are refused before the tool runs", () => {
  const publicKey = publicKeyFromSeed(rootSeed);
  const token = issue({ privateKey: rootSeed, iss: ROOT, sub: TOOL, capabilities: [TOOL], constraints: { max_calls: 1 } });
  let ran = false;
  const pay = guard(() => (ran = true), { capability: TOOL, publicKey, tracker: { checkAndRecord: async () => {} } });
  assert.throws(() => pay({ token }), code("CONSTRAINT_VIOLATION"));
  assert.equal(ran, false);
  const plain = issue({ privateKey: rootSeed, iss: ROOT, sub: TOOL, capabilities: [TOOL] });
  assert.throws(() => verify(plain, { publicKey, revocationStore: { isRevoked: async () => false } }), TypeError);
});

test("TokenIssuer enforces its policy", () => {
  const policy = new IssuerPolicy([new Grant({ iss: ROOT, sub: TOOL, capabilities: [TOOL], maxCalls: 2, delegates: [WORKER], pinnedParams: { flag: true } })]);
  const issuer = new TokenIssuer({ privateKey: rootSeed, policy });
  issuer.issue({ iss: ROOT, sub: TOOL, capabilities: [TOOL], constraints: { max_calls: 1, allowed_params: { flag: true } } });
  assert.throws(() => issuer.issue({ iss: ROOT, sub: TOOL, capabilities: [TOOL], constraints: { max_calls: 1, allowed_params: { flag: 1 } } }), code("POLICY_VIOLATION"));
  assert.throws(() => issuer.issue({ iss: ROOT, sub: TOOL, capabilities: [TOOL], constraints: { allowed_params: { flag: true } } }), code("POLICY_VIOLATION"));
  assert.throws(() => new Grant({ iss: ROOT, sub: TOOL, capabilities: [TOOL], maxCalls: 0 }), RangeError);
});

test("a rejecting async revocation store or link is refused without an unhandled rejection", async () => {
  const publicKey = publicKeyFromSeed(rootSeed);
  const token = issue({ privateKey: rootSeed, iss: ROOT, sub: TOOL, capabilities: [TOOL] });
  const unhandled = [];
  const onUnhandled = (reason) => unhandled.push(reason);
  process.on("unhandledRejection", onUnhandled);
  try {
    assert.throws(() => verify(token, { publicKey, revocationStore: { isRevoked: () => Promise.reject(new Error("down")) } }), TypeError);
    const { parent } = delegation();
    const asyncLink = { isRevoked: () => false, link: () => Promise.reject(new Error("down")) };
    assert.throws(() => attenuate({ privateKey: workerSeed, parent, iss: WORKER, capabilities: [TOOL], revocationStore: asyncLink }), TypeError);
    await new Promise((resolve) => setTimeout(resolve, 20));
  } finally {
    process.off("unhandledRejection", onUnhandled);
  }
  assert.deepEqual(unhandled, []);
});
