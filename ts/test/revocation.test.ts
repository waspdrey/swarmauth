/**
 * Revocation stores and their use in `verify` -- the TypeScript counterpart
 * to tests/test_revocation.py, plus cascading (descendant) revocation
 * through registered delegation links.
 */
import assert from "node:assert/strict";
import { test } from "node:test";

import {
  InMemoryDelegationRevocationStore,
  InMemoryRevocationStore,
  InvalidSignatureError,
  KeyPair,
  KeyRegistry,
  MalformedTokenError,
  TokenExpiredError,
  TokenRevokedError,
  buildToken,
  issue,
  parse,
  tokenKey,
  usageKey,
  verify,
} from "../src/index.js";
import type { CapabilityClaims, RevocationStore } from "../src/index.js";

const ROOT_ISS = "agent:orchestrator";
const DELEGATE_ISS = "agent:worker";
const TOOL = "tool:process_payout";
const T = "agent:test";

function nowSeconds(): number {
  return Math.floor(Date.now() / 1000);
}

function claimsFor(overrides: Partial<CapabilityClaims> & { jti: string }): CapabilityClaims {
  const now = nowSeconds();
  return {
    iss: ROOT_ISS,
    sub: TOOL,
    capabilities: [TOOL],
    constraints: { maxCalls: null, maxAmountUsd: null, rateLimitPerMin: null, allowedParams: {} },
    iat: now,
    exp: now + 20,
    ...overrides,
  };
}

/** A delegable parent minted by the root, and one attenuated child minted
 * from it by the delegate, plus a registry that trusts both keys. */
async function delegatedPair(): Promise<{ parent: string; child: string; registry: KeyRegistry }> {
  const rootKeys = await KeyPair.generate();
  const delegateKeys = await KeyPair.generate();
  const parent = await buildToken(rootKeys, claimsFor({ jti: "parent-1", dlg: DELEGATE_ISS }));
  const child = await buildToken(
    delegateKeys,
    claimsFor({ jti: "child-1", iss: DELEGATE_ISS, exp: nowSeconds() + 10, prf: parent }),
  );
  const registry = new KeyRegistry();
  registry.register(ROOT_ISS, rootKeys.publicBytes);
  registry.registerHolder(DELEGATE_ISS, delegateKeys.publicBytes);
  return { parent, child, registry };
}

async function directToken(): Promise<{ token: string; publicKey: Uint8Array; jti: string; exp: number }> {
  const keys = await KeyPair.generate();
  const token = await issue({ issuerKeyPair: keys, iss: "a", sub: "b", capabilities: ["x"] });
  const { jti, exp } = parse(token).claims;
  return { token, publicKey: keys.publicBytes, jti, exp };
}

// --- InMemoryRevocationStore ------------------------------------------------

test("an unrevoked jti is not revoked", () => {
  assert.equal(new InMemoryRevocationStore().isRevoked(T, "jti-1"), false);
});

test("revoke holds through the verifier's leeway after expiry, then is forgotten", (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_000_000 * 1000 });
  const store = new InMemoryRevocationStore();
  store.revoke(T, "jti-1", { expiresAt: 1_000_030 });
  assert.equal(store.isRevoked(T, "jti-1"), true);
  // verify still accepts the token up to exp + 2s leeway (and within that
  // second), so the revocation must still hold there.
  t.mock.timers.setTime(1_000_032 * 1000 + 999);
  assert.equal(store.isRevoked(T, "jti-1"), true);
  t.mock.timers.setTime(1_000_033 * 1000);
  assert.equal(store.isRevoked(T, "jti-1"), false);
});

test("a revoked token stays rejected inside the leeway after its exp", async (t) => {
  const { token, publicKey, jti, exp } = await directToken();
  const store = new InMemoryRevocationStore();
  store.revoke("a", jti, { expiresAt: exp });
  t.mock.timers.enable({ apis: ["Date"], now: (exp + 1) * 1000 });
  await assert.rejects(verify(token, { issuerPublicKey: publicKey, revocationStore: store }), TokenRevokedError);
});

test("revoking with an already-passed expiry is a no-op", () => {
  const store = new InMemoryRevocationStore();
  store.revoke(T, "jti-1", { expiresAt: nowSeconds() - 5 });
  assert.equal(store.isRevoked(T, "jti-1"), false);
});

test("a later revoke never shortens an existing revocation", (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 2_000_000 * 1000 });
  const store = new InMemoryRevocationStore();
  store.revoke(T, "jti-1", { expiresAt: 2_000_030 });
  store.revoke(T, "jti-1", { expiresAt: 2_000_005 });
  t.mock.timers.setTime(2_000_010 * 1000);
  assert.equal(store.isRevoked(T, "jti-1"), true);
});

// --- InMemoryDelegationRevocationStore --------------------------------------

test("revokeTree cascades through several delegation levels and spares other branches", () => {
  const exp = nowSeconds() + 30;
  const store = new InMemoryDelegationRevocationStore();
  // session -> orchestrator -> worker -> tool-call, plus an unrelated sibling branch.
  store.link({ parentIss: T, parentJti: "session", childIss: T, childJti: "orchestrator", childExpiresAt: exp });
  store.link({ parentIss: T, parentJti: "orchestrator", childIss: T, childJti: "worker", childExpiresAt: exp });
  store.link({ parentIss: T, parentJti: "worker", childIss: T, childJti: "tool-call", childExpiresAt: exp });
  store.link({ parentIss: T, parentJti: "session", childIss: T, childJti: "other-orchestrator", childExpiresAt: exp });

  store.revokeTree(T, "orchestrator", { expiresAt: exp });

  assert.equal(store.isRevoked(T, "orchestrator"), true);
  assert.equal(store.isRevoked(T, "worker"), true);
  assert.equal(store.isRevoked(T, "tool-call"), true);
  assert.equal(store.isRevoked(T, "session"), false);
  assert.equal(store.isRevoked(T, "other-orchestrator"), false);
});

test("revokeTree from the root revokes the whole tree", () => {
  const exp = nowSeconds() + 30;
  const store = new InMemoryDelegationRevocationStore();
  store.link({ parentIss: T, parentJti: "a", childIss: T, childJti: "b", childExpiresAt: exp });
  store.link({ parentIss: T, parentJti: "a", childIss: T, childJti: "c", childExpiresAt: exp });
  store.link({ parentIss: T, parentJti: "b", childIss: T, childJti: "d", childExpiresAt: exp });
  store.revokeTree(T, "a", { expiresAt: exp });
  for (const jti of ["a", "b", "c", "d"]) assert.equal(store.isRevoked(T, jti), true, jti);
});

test("plain revoke on a delegation store revokes only that jti", () => {
  const exp = nowSeconds() + 30;
  const store = new InMemoryDelegationRevocationStore();
  store.link({ parentIss: T, parentJti: "a", childIss: T, childJti: "b", childExpiresAt: exp });
  store.revoke(T, "a", { expiresAt: exp });
  assert.equal(store.isRevoked(T, "a"), true);
  assert.equal(store.isRevoked(T, "b"), false);
});

test("a child linked after its ancestor was revoked is revoked immediately", () => {
  const exp = nowSeconds() + 30;
  const store = new InMemoryDelegationRevocationStore();
  store.link({ parentIss: T, parentJti: "a", childIss: T, childJti: "b", childExpiresAt: exp });
  store.revokeTree(T, "a", { expiresAt: exp });
  store.link({ parentIss: T, parentJti: "b", childIss: T, childJti: "late-child", childExpiresAt: exp });
  assert.equal(store.isRevoked(T, "late-child"), true);
});

test("revokeTree terminates on a cyclic link graph", () => {
  const exp = nowSeconds() + 30;
  const store = new InMemoryDelegationRevocationStore();
  store.link({ parentIss: T, parentJti: "a", childIss: T, childJti: "b", childExpiresAt: exp });
  store.link({ parentIss: T, parentJti: "b", childIss: T, childJti: "a", childExpiresAt: exp });
  store.revokeTree(T, "a", { expiresAt: exp });
  assert.equal(store.isRevoked(T, "b"), true);
});

test("each descendant's revocation lasts until its own expiry", (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 3_000_000 * 1000 });
  const store = new InMemoryDelegationRevocationStore();
  store.link({ parentIss: T, parentJti: "parent", childIss: T, childJti: "child", childExpiresAt: 3_000_010 });
  store.revokeTree(T, "parent", { expiresAt: 3_000_030 });
  t.mock.timers.setTime(3_000_015 * 1000); // past the child's exp + retention
  assert.equal(store.isRevoked(T, "child"), false);
  assert.equal(store.isRevoked(T, "parent"), true);
});

// --- verify ------------------------------------------------------------------

test("verify rejects a revoked token", async () => {
  const { token, publicKey, jti, exp } = await directToken();
  const store = new InMemoryRevocationStore();
  store.revoke("a", jti, { expiresAt: exp });
  await assert.rejects(() => verify(token, { issuerPublicKey: publicKey, revocationStore: store }), TokenRevokedError);
});

test("verify accepts a token whose jti was never revoked", async () => {
  const revoked = await directToken();
  const { token, publicKey } = await directToken();
  const store = new InMemoryRevocationStore();
  store.revoke("a", revoked.jti, { expiresAt: revoked.exp });
  const claims = await verify(token, { issuerPublicKey: publicKey, revocationStore: store });
  assert.deepEqual(claims.capabilities, ["x"]);
});

test("verify without a revocation store ignores revocation", async () => {
  const { token, publicKey, jti, exp } = await directToken();
  new InMemoryRevocationStore().revoke("a", jti, { expiresAt: exp });
  await verify(token, { issuerPublicKey: publicKey });
});

test("verify awaits an asynchronous, pluggable store", async () => {
  const { token, publicKey, jti } = await directToken();
  const store: RevocationStore = {
    revoke: async () => {},
    isRevoked: async (iss, candidate) => iss === "a" && candidate === jti,
  };
  await assert.rejects(() => verify(token, { issuerPublicKey: publicKey, revocationStore: store }), TokenRevokedError);
});

test("verify checks revocation only after signature and expiry", async (t) => {
  const { token, publicKey, jti, exp } = await directToken();
  const store = new InMemoryRevocationStore();
  store.revoke("a", jti, { expiresAt: exp });

  const parts = token.split(".");
  const tampered = `${parts[0]}.${parts[1]}.${parts[2]?.startsWith("A") ? "B" : "A"}${parts[2]?.slice(1)}`;
  await assert.rejects(() => verify(tampered, { issuerPublicKey: publicKey, revocationStore: store }), InvalidSignatureError);

  t.mock.timers.enable({ apis: ["Date"], now: (exp + 60) * 1000 });
  await assert.rejects(() => verify(token, { issuerPublicKey: publicKey, revocationStore: store }), TokenExpiredError);
});

test("a delegated token verifies when nothing in its chain is revoked", async () => {
  const { child, registry } = await delegatedPair();
  const store = new InMemoryDelegationRevocationStore();
  const claims = await verify(child, { registry, revocationStore: store, audience: TOOL });
  assert.equal(claims.jti, "child-1");
});

test("verify rejects a delegated token when its parent jti is revoked, even without a link", async () => {
  const { parent, child, registry } = await delegatedPair();
  const store = new InMemoryRevocationStore();
  store.revoke(ROOT_ISS, "parent-1", { expiresAt: parse(parent).claims.exp });
  await assert.rejects(() => verify(child, { registry, revocationStore: store }), TokenRevokedError);
});

test("verify rejects a delegated token that was itself revoked", async () => {
  const { child, registry } = await delegatedPair();
  const store = new InMemoryRevocationStore();
  store.revoke(DELEGATE_ISS, "child-1", { expiresAt: parse(child).claims.exp });
  await assert.rejects(() => verify(child, { registry, revocationStore: store }), TokenRevokedError);
});

test("revokeTree on an upstream authorization rejects every linked descendant token", async () => {
  const { parent, child, registry } = await delegatedPair();
  const parentClaims = parse(parent).claims;
  const childClaims = parse(child).claims;
  const store = new InMemoryDelegationRevocationStore();
  // An application-level grant (e.g. an agent session) that minted the parent,
  // the parent token, and the attenuated child: three registered levels.
  store.link({ parentIss: "app:sessions", parentJti: "session-1", childIss: parentClaims.iss, childJti: parentClaims.jti, childExpiresAt: parentClaims.exp });
  store.link({ parentIss: parentClaims.iss, parentJti: parentClaims.jti, childIss: childClaims.iss, childJti: childClaims.jti, childExpiresAt: childClaims.exp });

  await verify(child, { registry, revocationStore: store });
  store.revokeTree("app:sessions", "session-1", { expiresAt: parentClaims.exp });

  assert.equal(store.isRevoked(parentClaims.iss, parentClaims.jti), true);
  assert.equal(store.isRevoked(childClaims.iss, childClaims.jti), true);
  await assert.rejects(() => verify(child, { registry, revocationStore: store }), TokenRevokedError);
});

test("revocations are bound to the issuer, so a copied jti is not revoked with it", () => {
  const exp = nowSeconds() + 30;
  const store = new InMemoryDelegationRevocationStore();
  store.link({ parentIss: ROOT_ISS, parentJti: "mallory-grant", childIss: "agent:mallory", childJti: "victim-jti", childExpiresAt: exp });
  store.revoke("agent:mallory", "victim-jti", { expiresAt: exp });
  store.revokeTree(ROOT_ISS, "mallory-grant", { expiresAt: exp });
  assert.equal(store.isRevoked("agent:mallory", "victim-jti"), true);
  assert.equal(store.isRevoked(ROOT_ISS, "victim-jti"), false);
  assert.notEqual(tokenKey("a", "b:c"), tokenKey("a:b", "c"));
});

test("token keys count UTF-8 bytes like every SDK", () => {
  // 12 code points, 13 UTF-16 units, 16 UTF-8 bytes: the spec fixes bytes.
  assert.equal(tokenKey("agent:café-🐝", "j1"), "16:agent:café-🐝:j1");
  assert.equal(usageKey({ ...claimsFor({ jti: "j1" }), iss: "agent:café-🐝" }), "16:agent:café-🐝:j1");
});

test("parse refuses an empty issuer or subject", async () => {
  const keys = await KeyPair.generate();
  for (const field of ["iss", "sub"] as const) {
    const token = await buildToken(keys, { ...claimsFor({ jti: "empty" }), [field]: "" });
    assert.throws(() => parse(token), MalformedTokenError);
  }
});

test("verify refuses a store written for the old isRevoked(jti) API", async () => {
  const { token, publicKey } = await directToken();
  const legacy = { revoke() {}, isRevoked(jti: string) { return jti === "never"; } } as unknown as RevocationStore;
  await assert.rejects(() => verify(token, { issuerPublicKey: publicKey, revocationStore: legacy }), TypeError);
});

test("old jti-only calls fail loudly", () => {
  const store = new InMemoryDelegationRevocationStore() as unknown as {
    revoke: (...args: unknown[]) => void;
    link: (...args: unknown[]) => void;
    isRevoked: (...args: unknown[]) => boolean;
  };
  const exp = nowSeconds() + 30;
  assert.throws(() => store.revoke("jti-1", { expiresAt: exp }), TypeError);
  assert.throws(() => store.link("parent", "child", { childExpiresAt: exp }), TypeError);
  assert.throws(() => store.isRevoked("", "jti-1"), TypeError);
});
