/**
 * OAuth RAR profile (SPEC.md §14) against spec/test-vectors/rar-vectors.json,
 * plus the verifier ceiling end to end through KeyRegistry and verify().
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  AuthorizationDetailsError,
  KeyPair,
  KeyRegistry,
  PolicyViolationError,
  RAR_TYPE,
  TokenIssuer,
  assertWithinCeiling,
  attenuate,
  formatAmount,
  fromAuthorizationDetails,
  grantToAuthorizationDetails,
  issue,
  parse,
  parseAmount,
  toAuthorizationDetails,
  verify,
} from "../src/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const vectors = JSON.parse(
  readFileSync(path.join(__dirname, "..", "..", "..", "spec", "test-vectors", "rar-vectors.json"), "utf-8"),
);

interface ProjectionCase {
  name: string;
  token: string;
  options: { approval_call_hash?: string; purpose?: string; accountable_owner?: string; exclusions?: string[] };
  expected: unknown;
}

test("vector file names the type", () => {
  assert.equal(vectors.type, RAR_TYPE);
});

for (const c of vectors.projection_cases as ProjectionCase[]) {
  test(`projection vector: ${c.name}`, async () => {
    const claims = parse(c.token).claims;
    const options: Parameters<typeof toAuthorizationDetails>[1] = {};
    if (c.options.approval_call_hash !== undefined) options.approvalCallHash = c.options.approval_call_hash;
    if (c.options.purpose !== undefined) options.purpose = c.options.purpose;
    if (c.options.accountable_owner !== undefined) options.accountableOwner = c.options.accountable_owner;
    if (c.options.exclusions !== undefined) options.exclusions = c.options.exclusions;
    assert.deepEqual(await toAuthorizationDetails(claims, options), c.expected);
    assert.deepEqual(grantToAuthorizationDetails(fromAuthorizationDetails(c.expected)), c.expected);
  });
}

for (const c of vectors.parse_cases as { name: string; input: unknown; valid: boolean; roundtrip?: unknown; error_code?: string }[]) {
  test(`parse vector: ${c.name}`, () => {
    if (c.valid) {
      assert.deepEqual(grantToAuthorizationDetails(fromAuthorizationDetails(c.input)), c.roundtrip);
    } else {
      assert.throws(
        () => fromAuthorizationDetails(c.input),
        (error: unknown) => error instanceof AuthorizationDetailsError && error.code === c.error_code,
      );
    }
  });
}

test("amount vectors", () => {
  for (const c of vectors.amount_cases as { value: number; text: string }[]) {
    assert.equal(formatAmount(c.value), c.text);
    assert.equal(parseAmount(c.text), c.value);
  }
});

for (const c of vectors.ceiling_cases as { name: string; token: string; ceiling: unknown; expect: string }[]) {
  test(`ceiling vector: ${c.name}`, () => {
    const claims = parse(c.token).claims;
    const ceiling = fromAuthorizationDetails(c.ceiling);
    if (c.expect === "within") {
      assertWithinCeiling(claims, ceiling);
    } else {
      assert.throws(
        () => assertWithinCeiling(claims, ceiling),
        (error: unknown) => error instanceof PolicyViolationError && error.code === c.expect,
      );
    }
  });
}

test("verify enforces a registered ceiling for root and holder keys", async () => {
  const root = await KeyPair.generate();
  const worker = await KeyPair.generate();
  const registry = new KeyRegistry();
  registry.register("agent:buyer", root.publicBytes, {
    ceiling: fromAuthorizationDetails({
      type: RAR_TYPE,
      locations: ["tool:payments"],
      actions: ["payment:*"],
      limits: { max_amount: { currency: "USD", amount: "100.0" } },
      delegation: { may_delegate_to: "agent:worker" },
    }),
  });
  registry.registerHolder("agent:worker", worker.publicBytes, {
    ceiling: fromAuthorizationDetails({ type: RAR_TYPE, actions: ["payment:send"] }),
  });

  const inside = await issue({ issuerKeyPair: root, iss: "agent:buyer", sub: "tool:payments", capabilities: ["payment:send"], constraints: { maxAmountUsd: 50 } });
  assert.equal((await verify(inside, { registry })).iss, "agent:buyer");
  const over = await issue({ issuerKeyPair: root, iss: "agent:buyer", sub: "tool:payments", capabilities: ["payment:send"], constraints: { maxAmountUsd: 500 } });
  await assert.rejects(verify(over, { registry }), PolicyViolationError);
  const elsewhere = await issue({ issuerKeyPair: root, iss: "agent:buyer", sub: "tool:payroll", capabilities: ["payment:send"], constraints: { maxAmountUsd: 5 } });
  await assert.rejects(verify(elsewhere, { registry }), PolicyViolationError);

  const parent = await issue({ issuerKeyPair: root, iss: "agent:buyer", sub: "tool:payments", capabilities: ["payment:*"], constraints: { maxAmountUsd: 50 }, dlg: "agent:worker" });
  const child = await attenuate({ issuerKeyPair: worker, parent, iss: "agent:worker", capabilities: ["payment:send"], constraints: { maxAmountUsd: 10 } });
  assert.equal((await verify(child, { registry })).iss, "agent:worker");
  const wideChild = await attenuate({ issuerKeyPair: worker, parent, iss: "agent:worker", capabilities: ["payment:refund"], constraints: { maxAmountUsd: 10 } });
  await assert.rejects(verify(wideChild, { registry }), PolicyViolationError);

  // Rotating a key keeps the ceiling; revoking the issuer drops it.
  registry.register("agent:buyer", (await KeyPair.generate()).publicBytes, { rotate: true });
  assert.ok(registry.ceilingFor("agent:buyer"));
  registry.revokeIssuer("agent:buyer");
  assert.equal(registry.ceilingFor("agent:buyer"), undefined);

  assert.throws(
    () => registry.setCeiling("agent:x", fromAuthorizationDetails({ type: RAR_TYPE, actions: ["x:y"], approval: { required: true, call_hash: "0".repeat(64) } })),
    AuthorizationDetailsError,
  );
});

test("TokenIssuer tokens project with the same shape", async () => {
  const keys = await KeyPair.generate();
  const token = await new TokenIssuer(keys).issue({ iss: "agent:a", sub: "tool:x", capabilities: ["tool:x"], constraints: { maxCalls: 1 } });
  const claims = await verify(token, { issuerPublicKey: keys.publicBytes });
  assert.deepEqual(await toAuthorizationDetails(claims), {
    type: RAR_TYPE,
    locations: ["tool:x"],
    actions: ["tool:x"],
    limits: { max_calls: 1 },
  });
});
