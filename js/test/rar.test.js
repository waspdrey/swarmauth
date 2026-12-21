// OAuth RAR profile (SPEC.md section 14) against spec/test-vectors/rar-vectors.json,
// plus the verifier ceiling end to end through KeyRegistry and verify().
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";

import {
  KeyRegistry,
  RAR_TYPE,
  assertWithinCeiling,
  attenuate,
  formatAmount,
  fromAuthorizationDetails,
  grantToAuthorizationDetails,
  issue,
  parse,
  parseAmount,
  publicKeyFromSeed,
  toAuthorizationDetails,
  verify,
} from "../src/index.js";

const vectors = JSON.parse(readFileSync(new URL("../../spec/test-vectors/rar-vectors.json", import.meta.url), "utf8"));

const code = (expected) => (error) => error?.code === expected;

test("vector file names the type", () => {
  assert.equal(vectors.type, RAR_TYPE);
});

for (const c of vectors.projection_cases) {
  test(`projection vector: ${c.name}`, () => {
    const claims = parse(c.token).claims;
    const options = {};
    if (c.options.approval_call_hash !== undefined) options.approvalCallHash = c.options.approval_call_hash;
    if (c.options.purpose !== undefined) options.purpose = c.options.purpose;
    if (c.options.accountable_owner !== undefined) options.accountableOwner = c.options.accountable_owner;
    if (c.options.exclusions !== undefined) options.exclusions = c.options.exclusions;
    assert.deepEqual(toAuthorizationDetails(claims, options), c.expected);
    assert.deepEqual(grantToAuthorizationDetails(fromAuthorizationDetails(c.expected)), c.expected);
  });
}

for (const c of vectors.parse_cases) {
  test(`parse vector: ${c.name}`, () => {
    if (c.valid) assert.deepEqual(grantToAuthorizationDetails(fromAuthorizationDetails(c.input)), c.roundtrip);
    else assert.throws(() => fromAuthorizationDetails(c.input), code(c.error_code));
  });
}

test("amount vectors", () => {
  for (const c of vectors.amount_cases) {
    assert.equal(formatAmount(c.value), c.text);
    assert.equal(parseAmount(c.text), c.value);
  }
});

for (const c of vectors.ceiling_cases) {
  test(`ceiling vector: ${c.name}`, () => {
    const claims = parse(c.token).claims;
    const ceiling = fromAuthorizationDetails(c.ceiling);
    if (c.expect === "within") assertWithinCeiling(claims, ceiling);
    else assert.throws(() => assertWithinCeiling(claims, ceiling), code(c.expect));
  });
}

test("verify enforces a registered ceiling for root and holder keys", () => {
  const rootSeed = randomBytes(32);
  const workerSeed = randomBytes(32);
  const registry = new KeyRegistry();
  registry.register("agent:buyer", publicKeyFromSeed(rootSeed), {
    ceiling: fromAuthorizationDetails({
      type: RAR_TYPE,
      locations: ["tool:payments"],
      actions: ["payment:*"],
      limits: { max_amount: { currency: "USD", amount: "100.0" } },
      delegation: { may_delegate_to: "agent:worker" },
    }),
  });
  registry.registerHolder("agent:worker", publicKeyFromSeed(workerSeed), {
    ceiling: fromAuthorizationDetails({ type: RAR_TYPE, actions: ["payment:send"] }),
  });
  const mint = (fields) => issue({ privateKey: rootSeed, iss: "agent:buyer", sub: "tool:payments", capabilities: ["payment:send"], ...fields });

  assert.equal(verify(mint({ constraints: { max_amount_usd: 50 } }), { registry }).iss, "agent:buyer");
  assert.throws(() => verify(mint({ constraints: { max_amount_usd: 500 } }), { registry }), code("POLICY_VIOLATION"));
  assert.throws(() => verify(mint({ sub: "tool:payroll", constraints: { max_amount_usd: 5 } }), { registry }), code("POLICY_VIOLATION"));

  const parent = mint({ capabilities: ["payment:*"], constraints: { max_amount_usd: 50 }, dlg: "agent:worker" });
  const child = attenuate({ privateKey: workerSeed, parent, iss: "agent:worker", capabilities: ["payment:send"], constraints: { max_amount_usd: 10 } });
  assert.equal(verify(child, { registry }).iss, "agent:worker");
  const wide = attenuate({ privateKey: workerSeed, parent, iss: "agent:worker", capabilities: ["payment:refund"], constraints: { max_amount_usd: 10 } });
  assert.throws(() => verify(wide, { registry }), code("POLICY_VIOLATION"));

  // Projection of a verified delegated child points back at its parent.
  const detail = toAuthorizationDetails(verify(child, { registry }));
  assert.equal(detail.parent.iss, "agent:buyer");
  assert.equal(detail.parent.jti, parse(parent).claims.jti);

  registry.register("agent:buyer", publicKeyFromSeed(randomBytes(32)), { rotate: true });
  assert.ok(registry.ceilingFor("agent:buyer"));
  registry.revokeIssuer("agent:buyer");
  assert.equal(registry.ceilingFor("agent:buyer"), undefined);
  assert.throws(
    () => registry.setCeiling("agent:x", fromAuthorizationDetails({ type: RAR_TYPE, actions: ["x:y"], approval: { required: true, call_hash: "0".repeat(64) } })),
    code("INVALID_AUTHORIZATION_DETAILS"),
  );
});
