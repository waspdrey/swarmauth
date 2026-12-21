/**
 * OAuth 2.0 Rich Authorization Requests (RFC 9396) profile -- TypeScript
 * counterpart to swarmauth/rar.py. SPEC.md §14 defines the object; this
 * module implements it and is checked against spec/test-vectors/rar-vectors.json.
 *
 * The JCT stays SwarmAuth's execution credential. `toAuthorizationDetails`
 * publishes a verified token's grant as one `authorization_details` object;
 * `fromAuthorizationDetails` parses one back; `assertWithinCeiling` is the
 * verifier ceiling (§14.6) that `verify` applies when a KeyRegistry holds one.
 */
import { isJsonValue, jsonValuesEqual, type JsonValue } from "./canonicalJson.js";
import { AuthorizationDetailsError, PolicyViolationError } from "./errors.js";
import { capabilityCovered, limitIsWider, parse, type CapabilityClaims, type NormalizedConstraints } from "./token.js";

/** RFC 9396 `type` of SwarmAuth's authorization_details object. */
export const RAR_TYPE = "https://waspdrey.github.io/swarmauth/rar/capability/v1";
export const AMOUNT_CURRENCY = "USD";

const TOP_LEVEL_FIELDS = new Set([
  "type",
  "locations",
  "actions",
  "limits",
  "params",
  "delegation",
  "parent",
  "approval",
  "purpose",
  "accountable_owner",
  "exclusions",
]);
const LIMIT_FIELDS = new Set(["max_calls", "max_amount", "rate_limit_per_min"]);
const AMOUNT_TEXT = /^(0|[1-9][0-9]*)(\.[0-9]+)?$/;
const HEX_SHA256 = /^[0-9a-f]{64}$/;

export interface ParentRef {
  iss: string;
  jti: string;
  tokenHash: string;
}

/** One parsed SwarmAuth authorization_details object. Empty `locations`
 * means no audience is named: valid for a ceiling, never produced by a
 * projection. */
export interface RarGrant {
  actions: string[];
  locations: string[];
  constraints: NormalizedConstraints;
  delegate?: string;
  parent?: ParentRef;
  approvalRequired: boolean;
  approvalCallHash?: string;
  purpose?: string;
  accountableOwner?: string;
  exclusions: string[];
}

export interface ProjectionOptions {
  /** SHA-256 hex of the exact call a human approved (RFC 9396 §7.1 enrichment). */
  approvalCallHash?: string;
  purpose?: string;
  accountableOwner?: string;
  exclusions?: string[];
}

export type AuthorizationDetail = { [key: string]: JsonValue };

function fail(message: string): never {
  throw new AuthorizationDetailsError(message);
}

/** Decimal string for an amount: shortest round-trip digits, positional,
 * at least one digit after the point (`1000` -> "1000.0", `1e-5` -> "0.00001"). */
export function formatAmount(value: number): string {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
    fail("amount must be a finite, non-negative number");
  }
  if (value === 0) return "0.0";
  const [mantissa, expText] = value.toExponential().split("e") as [string, string];
  const exponent = Number(expText);
  const digits = mantissa.replace(".", "");
  if (exponent < 0) return `0.${"0".repeat(-exponent - 1)}${digits}`;
  const intLen = exponent + 1;
  if (digits.length <= intLen) return `${digits}${"0".repeat(intLen - digits.length)}.0`;
  return `${digits.slice(0, intLen)}.${digits.slice(intLen)}`;
}

/** Inverse of `formatAmount`; rejects exponents, signs and leading zeros. */
export function parseAmount(text: unknown): number {
  if (typeof text !== "string" || !AMOUNT_TEXT.test(text)) {
    fail("limits.max_amount.amount must be a plain decimal string");
  }
  const value = Number(text);
  if (!Number.isFinite(value)) fail("limits.max_amount.amount is out of range");
  return value;
}

/** SHA-256 hex of a parent JCT's compact serialization. */
export async function parentTokenHash(parentToken: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(parentToken));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/** Serialize a grant to its wire object (the inverse of parsing). */
export function grantToAuthorizationDetails(grant: RarGrant): AuthorizationDetail {
  const out: AuthorizationDetail = { type: RAR_TYPE };
  if (grant.locations.length) out.locations = [...grant.locations];
  out.actions = [...grant.actions];
  const limits: AuthorizationDetail = {};
  const c = grant.constraints;
  if (c.maxCalls !== null) limits.max_calls = c.maxCalls;
  if (c.maxAmountUsd !== null) limits.max_amount = { currency: AMOUNT_CURRENCY, amount: formatAmount(c.maxAmountUsd) };
  if (c.rateLimitPerMin !== null) limits.rate_limit_per_min = c.rateLimitPerMin;
  if (Object.keys(limits).length) out.limits = limits;
  if (Object.keys(c.allowedParams).length) out.params = { ...c.allowedParams };
  if (grant.delegate !== undefined) out.delegation = { may_delegate_to: grant.delegate };
  if (grant.parent) out.parent = { iss: grant.parent.iss, jti: grant.parent.jti, token_hash: grant.parent.tokenHash };
  if (grant.approvalRequired || grant.approvalCallHash !== undefined) {
    out.approval = grant.approvalCallHash === undefined ? { required: true } : { required: true, call_hash: grant.approvalCallHash };
  }
  if (grant.purpose !== undefined) out.purpose = grant.purpose;
  if (grant.accountableOwner !== undefined) out.accountable_owner = grant.accountableOwner;
  if (grant.exclusions.length) out.exclusions = [...grant.exclusions];
  return out;
}

/** Project verified claims into one SwarmAuth authorization_details object.
 * Pass claims from `verify`: projecting an unverified token publishes a
 * grant nobody checked. Asynchronous only because Web Crypto hashes the
 * parent token of a delegated child. */
export async function toAuthorizationDetails(claims: CapabilityClaims, options: ProjectionOptions = {}): Promise<AuthorizationDetail> {
  let parent: ParentRef | undefined;
  if (claims.prf !== undefined) {
    const parentClaims = parse(claims.prf).claims;
    parent = { iss: parentClaims.iss, jti: parentClaims.jti, tokenHash: await parentTokenHash(claims.prf) };
  }
  if (options.approvalCallHash !== undefined && !HEX_SHA256.test(options.approvalCallHash)) {
    fail("approvalCallHash must be 64 lowercase hex characters");
  }
  const grant: RarGrant = {
    actions: [...claims.capabilities],
    locations: [claims.sub],
    constraints: claims.constraints,
    approvalRequired: options.approvalCallHash !== undefined,
    exclusions: options.exclusions?.length ? stringList(options.exclusions, "exclusions") : [],
  };
  if (claims.dlg !== undefined) grant.delegate = claims.dlg;
  if (parent) grant.parent = parent;
  if (options.approvalCallHash !== undefined) grant.approvalCallHash = options.approvalCallHash;
  if (options.purpose !== undefined) grant.purpose = requiredText(options.purpose, "purpose");
  if (options.accountableOwner !== undefined) grant.accountableOwner = requiredText(options.accountableOwner, "accountable_owner");
  return grantToAuthorizationDetails(grant);
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function stringList(value: unknown, name: string): string[] {
  if (!Array.isArray(value) || value.length === 0) fail(`${name} must be a non-empty array of strings`);
  if (value.some((item) => typeof item !== "string" || item.length === 0)) fail(`${name} must contain only non-empty strings`);
  if (new Set(value).size !== value.length) fail(`${name} must not contain duplicates`);
  return [...(value as string[])];
}

function requiredText(value: unknown, name: string): string {
  if (typeof value !== "string" || value.length === 0) fail(`${name} must be a non-empty string`);
  return value;
}

function count(value: unknown, name: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 1) fail(`${name} must be an integer >= 1`);
  return value;
}

function exactKeys(value: Record<string, unknown>, keys: string[]): boolean {
  const names = Object.keys(value);
  return names.length === keys.length && keys.every((key) => Object.prototype.hasOwnProperty.call(value, key));
}

/** Parse one SwarmAuth object, or pick the one SwarmAuth object out of an
 * authorization_details array (objects of other types are ignored). Unknown
 * fields anywhere reject the whole object. */
export function fromAuthorizationDetails(value: unknown): RarGrant {
  if (Array.isArray(value)) {
    if (value.some((item) => !isObject(item) || typeof item.type !== "string")) {
      fail("every authorization_details entry must be an object with a string type");
    }
    const ours = value.filter((item) => (item as Record<string, unknown>).type === RAR_TYPE);
    if (ours.length !== 1) fail(`expected exactly one authorization_details object of type ${RAR_TYPE}, found ${ours.length}`);
    return parseObject(ours[0] as Record<string, unknown>);
  }
  if (isObject(value)) return parseObject(value);
  fail("authorization_details must be an object or an array of objects");
}

function parseObject(value: Record<string, unknown>): RarGrant {
  if (value.type !== RAR_TYPE) fail(`authorization_details type must be ${RAR_TYPE}`);
  const unknown = Object.keys(value).filter((key) => !TOP_LEVEL_FIELDS.has(key)).sort();
  if (unknown.length) fail(`unknown authorization_details fields: ${unknown.join(", ")}`);
  const has = (key: string): boolean => Object.prototype.hasOwnProperty.call(value, key);

  const locations = has("locations") ? stringList(value.locations, "locations") : [];
  if (!has("actions")) fail("authorization_details requires actions");
  const actions = stringList(value.actions, "actions");

  const constraints: NormalizedConstraints = { maxCalls: null, maxAmountUsd: null, rateLimitPerMin: null, allowedParams: {} };
  if (has("limits")) {
    const limits = value.limits;
    if (!isObject(limits) || Object.keys(limits).length === 0) fail("limits must be a non-empty object when present");
    const unknownLimits = Object.keys(limits).filter((key) => !LIMIT_FIELDS.has(key)).sort();
    if (unknownLimits.length) fail(`unknown limits fields: ${unknownLimits.join(", ")}`);
    if ("max_calls" in limits) constraints.maxCalls = count(limits.max_calls, "limits.max_calls");
    if ("rate_limit_per_min" in limits) constraints.rateLimitPerMin = count(limits.rate_limit_per_min, "limits.rate_limit_per_min");
    if ("max_amount" in limits) {
      const amount = limits.max_amount;
      if (!isObject(amount) || !exactKeys(amount, ["currency", "amount"])) fail("limits.max_amount must have exactly currency and amount");
      if (amount.currency !== AMOUNT_CURRENCY) fail(`limits.max_amount.currency must be ${AMOUNT_CURRENCY}`);
      constraints.maxAmountUsd = parseAmount(amount.amount);
    }
  }
  if (has("params")) {
    const params = value.params;
    if (!isObject(params) || Object.keys(params).length === 0 || !isJsonValue(params)) fail("params must be a non-empty object of JSON values when present");
    constraints.allowedParams = { ...(params as Record<string, JsonValue>) };
  }

  const grant: RarGrant = { actions, locations, constraints, approvalRequired: false, exclusions: [] };
  if (has("delegation")) {
    const delegation = value.delegation;
    if (!isObject(delegation) || !exactKeys(delegation, ["may_delegate_to"])) fail("delegation must have exactly may_delegate_to");
    grant.delegate = requiredText(delegation.may_delegate_to, "delegation.may_delegate_to");
  }
  if (has("parent")) {
    const parent = value.parent;
    if (!isObject(parent) || !exactKeys(parent, ["iss", "jti", "token_hash"])) fail("parent must have exactly iss, jti and token_hash");
    if (typeof parent.token_hash !== "string" || !HEX_SHA256.test(parent.token_hash)) fail("parent.token_hash must be 64 lowercase hex characters");
    grant.parent = { iss: requiredText(parent.iss, "parent.iss"), jti: requiredText(parent.jti, "parent.jti"), tokenHash: parent.token_hash };
  }
  if (grant.delegate !== undefined && grant.parent) fail("a delegated child cannot itself carry delegation");
  if (has("approval")) {
    const approval = value.approval;
    if (!isObject(approval) || !("required" in approval) || Object.keys(approval).some((key) => key !== "required" && key !== "call_hash")) {
      fail("approval must have required and optionally call_hash");
    }
    if (approval.required !== true) fail("approval.required must be true when approval is present");
    grant.approvalRequired = true;
    if ("call_hash" in approval) {
      if (typeof approval.call_hash !== "string" || !HEX_SHA256.test(approval.call_hash)) fail("approval.call_hash must be 64 lowercase hex characters");
      grant.approvalCallHash = approval.call_hash;
    }
  }
  if (has("purpose")) grant.purpose = requiredText(value.purpose, "purpose");
  if (has("accountable_owner")) grant.accountableOwner = requiredText(value.accountable_owner, "accountable_owner");
  if (has("exclusions")) grant.exclusions = stringList(value.exclusions, "exclusions");
  return grant;
}

/** Reject objects that cannot be a standing ceiling (per-token parent or
 * per-call approval hash). */
export function validateCeiling(ceiling: RarGrant): RarGrant {
  if (!isObject(ceiling) || !Array.isArray((ceiling as RarGrant).actions)) {
    throw new TypeError("ceiling must be a RarGrant (see fromAuthorizationDetails)");
  }
  if (ceiling.parent || ceiling.approvalCallHash !== undefined) fail("a ceiling cannot carry parent or approval.call_hash");
  return ceiling;
}

/** Throw PolicyViolationError unless the token fits inside `ceiling`: the
 * attenuation rules of SPEC.md §12 applied to the issuer's registered
 * ceiling instead of a parent token (§14.6). */
export function assertWithinCeiling(claims: CapabilityClaims, ceiling: RarGrant): void {
  const iss = claims.iss;
  if (ceiling.locations.length && !capabilityCovered(claims.sub, ceiling.locations)) {
    throw new PolicyViolationError(`Audience '${claims.sub}' is outside the ceiling registered for '${iss}'`);
  }
  for (const capability of claims.capabilities) {
    if (!capabilityCovered(capability, ceiling.actions)) {
      throw new PolicyViolationError(`Capability '${capability}' is outside the ceiling registered for '${iss}'`);
    }
    if (ceiling.exclusions.some((excluded) => capabilityCovered(capability, [excluded]) || capabilityCovered(excluded, [capability]))) {
      throw new PolicyViolationError(`Capability '${capability}' is excluded by the ceiling registered for '${iss}'`);
    }
  }
  for (const name of ["maxCalls", "maxAmountUsd", "rateLimitPerMin"] as const) {
    if (limitIsWider(claims.constraints[name], ceiling.constraints[name])) {
      throw new PolicyViolationError(`${name} is outside the ceiling registered for '${iss}'`);
    }
  }
  const pins = claims.constraints.allowedParams;
  for (const [key, expected] of Object.entries(ceiling.constraints.allowedParams)) {
    if (!Object.prototype.hasOwnProperty.call(pins, key) || !jsonValuesEqual(pins[key], expected)) {
      throw new PolicyViolationError(`Token does not pin '${key}' as the ceiling registered for '${iss}' requires`);
    }
  }
  if (claims.dlg !== undefined && claims.dlg !== ceiling.delegate) {
    throw new PolicyViolationError(`Delegation to '${claims.dlg}' is outside the ceiling registered for '${iss}'`);
  }
}
