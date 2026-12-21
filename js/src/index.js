/**
 * SwarmAuth for JavaScript. Same JCT wire format as the Python reference SDK.
 * Verify tokens against spec/test-vectors/vectors.json before trusting a change.
 */
import { AsyncLocalStorage } from "node:async_hooks";
import { createHash, createPrivateKey, createPublicKey, randomBytes, sign, verify as verifyEd25519 } from "node:crypto";

export const MAX_TTL_SECONDS = 30;
/** Largest clock-skew allowance a verifier may use. Revocation stores and
 * usage trackers keep records this long past `exp` (plus the partial second
 * that integer checks accept), matching the Go SDK. */
export const MAX_LEEWAY_SECONDS = 2;
export const REVOCATION_RETENTION_SECONDS = MAX_LEEWAY_SECONDS + 1;
const TOKEN_TYPE = "JCT";
const ALG = "EdDSA";
const PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

const tokenContext = new AsyncLocalStorage();

export class SwarmAuthError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "SwarmAuthError";
    this.code = code;
  }
}

function fail(code, message) {
  throw new SwarmAuthError(code, message);
}

export function b64urlEncode(data) {
  return Buffer.from(data).toString("base64url");
}

const B64URL = /^[A-Za-z0-9_-]*$/;

/** Strict unpadded base64url: characters outside the alphabet (including `=`)
 * and impossible lengths throw instead of being silently dropped by Buffer. */
export function b64urlDecode(text) {
  if (typeof text !== "string" || !B64URL.test(text) || text.length % 4 === 1) {
    throw new TypeError("not unpadded base64url");
  }
  return Buffer.from(text, "base64url");
}

/** Python `repr(float)`, which is what the reference SDK signs for
 * `max_amount_usd`: `5.0`, `250.5`, `1e-05`, `1e+16`. */
export function pythonFloatRepr(value) {
  if (!Number.isFinite(value)) fail("CONSTRAINT_VIOLATION", "max_amount_usd must be finite");
  if (value === 0) return Object.is(value, -0) ? "-0.0" : "0.0";
  const [mantissa, expText] = value.toExponential().split("e");
  const exponent = Number(expText);
  const sign = mantissa.startsWith("-") ? "-" : "";
  const digits = mantissa.replace("-", "").replace(".", "");
  if (exponent < -4 || exponent >= 16) {
    const fraction = digits.length > 1 ? `${digits[0]}.${digits.slice(1)}` : digits;
    return `${sign}${fraction}e${exponent < 0 ? "-" : "+"}${String(Math.abs(exponent)).padStart(2, "0")}`;
  }
  if (exponent < 0) return `${sign}0.${"0".repeat(-exponent - 1)}${digits}`;
  const intLen = exponent + 1;
  if (digits.length <= intLen) return `${sign}${digits}${"0".repeat(intLen - digits.length)}.0`;
  return `${sign}${digits.slice(0, intLen)}.${digits.slice(intLen)}`;
}

const wireAmount = pythonFloatRepr;

/** Python `json.dumps(..., ensure_ascii=True)` string encoding: every
 * character outside printable ASCII is `\uXXXX`-escaped. */
function encodeString(value) {
  return JSON.stringify(value).replace(/[\u007f-\uffff]/g, (ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, "0")}`);
}

function encode(value) {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "string") return encodeString(value);
  if (typeof value === "number") {
    if (!Number.isFinite(value)) fail("MALFORMED_TOKEN", "non-finite number in claims");
    if (Number.isInteger(value)) return String(value);
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(encode).join(",")}]`;
  if (typeof value === "object") {
    const keys = Object.keys(value).sort();
    return `{${keys.map((key) => `${encodeString(key)}:${encode(value[key])}`).join(",")}}`;
  }
  fail("MALFORMED_TOKEN", "unsupported JSON value");
}

export function canonicalJson(value) {
  return encode(value);
}

function constraintsWire(constraints = {}) {
  const allowed = constraints.allowed_params ?? {};
  const amount = constraints.max_amount_usd == null ? "null" : wireAmount(constraints.max_amount_usd);
  const calls = constraints.max_calls == null ? "null" : String(constraints.max_calls);
  const rate = constraints.rate_limit_per_min == null ? "null" : String(constraints.rate_limit_per_min);
  return `{"allowed_params":${encode(allowed)},"max_amount_usd":${amount},"max_calls":${calls},"rate_limit_per_min":${rate}}`;
}

function claimsWire(claims) {
  const body = {
    capabilities: claims.capabilities,
    constraints: claims.constraints,
    exp: claims.exp,
    iat: claims.iat,
    iss: claims.iss,
    jti: claims.jti,
    sub: claims.sub,
  };
  if (claims.dlg) body.dlg = claims.dlg;
  if (claims.prf) body.prf = claims.prf;
  const encoded = encode(body);
  return encoded.replace(
    `"constraints":${encode(claims.constraints)}`,
    `"constraints":${constraintsWire(claims.constraints)}`,
  );
}

function privateKeyFromSeed(seed) {
  return createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX, Buffer.from(seed)]), format: "der", type: "pkcs8" });
}

function publicKeyFromRaw(raw) {
  return createPublicKey({ key: Buffer.concat([SPKI_PREFIX, Buffer.from(raw)]), format: "der", type: "spki" });
}

export function publicKeyFromSeed(seed) {
  const key = createPublicKey(privateKeyFromSeed(seed));
  const der = key.export({ format: "der", type: "spki" });
  return der.subarray(der.length - 32);
}

function requireTtl(ttlSeconds) {
  if (!Number.isInteger(ttlSeconds) || ttlSeconds <= 0 || ttlSeconds > MAX_TTL_SECONDS) {
    throw new Error(`ttlSeconds must be an integer from 1 to ${MAX_TTL_SECONDS}`);
  }
}

function signToken(seed, claims) {
  const publicKey = publicKeyFromSeed(seed);
  const header = { alg: ALG, kid: b64urlEncode(publicKey), typ: TOKEN_TYPE };
  const headerB64 = b64urlEncode(Buffer.from(canonicalJson(header)));
  const payloadB64 = b64urlEncode(Buffer.from(claimsWire(claims)));
  const signingInput = `${headerB64}.${payloadB64}`;
  const signature = sign(null, Buffer.from(signingInput), privateKeyFromSeed(seed));
  return `${signingInput}.${b64urlEncode(signature)}`;
}

function validatedConstraints(constraints = {}) {
  const error = constraintsError(constraints ?? {});
  if (error) throw new TypeError(`Invalid constraints: ${error}`);
  return emptyConstraints(constraints ?? {});
}

function requireRequestFields({ iss, sub, capabilities, dlg }) {
  if (typeof iss !== "string" || !iss) throw new TypeError("iss must be a non-empty string");
  if (sub !== undefined && (typeof sub !== "string" || !sub)) throw new TypeError("sub must be a non-empty string");
  if (!Array.isArray(capabilities) || capabilities.length === 0 || !capabilities.every((c) => typeof c === "string" && c)) {
    throw new TypeError("capabilities must be a non-empty array of non-empty strings");
  }
  if (dlg !== undefined && dlg !== null && (typeof dlg !== "string" || !dlg)) throw new TypeError("dlg must be a non-empty string");
}

/** Sign a token. `iat`, `exp` and `jti` exist only for conformance tooling
 * that reproduces fixed test vectors; real callers leave them unset. */
export function issue({ privateKey, iss, sub, capabilities, constraints, ttlSeconds = 10, dlg, iat, exp, jti }) {
  const seed = Buffer.from(privateKey);
  if (seed.length !== 32) throw new Error("privateKey must be a 32-byte Ed25519 seed");
  if (iat == null) requireTtl(ttlSeconds);
  requireRequestFields({ iss, sub, capabilities, dlg });
  const now = iat ?? Math.floor(Date.now() / 1000);
  const claims = {
    iss,
    sub,
    capabilities: [...capabilities],
    constraints: validatedConstraints(constraints),
    iat: now,
    exp: exp ?? now + ttlSeconds,
    jti: jti ?? b64urlEncode(randomBytes(16)),
  };
  if (dlg) claims.dlg = dlg;
  return signToken(seed, claims);
}

function emptyConstraints(constraints = {}) {
  return {
    allowed_params: constraints.allowed_params ?? {},
    max_amount_usd: constraints.max_amount_usd ?? null,
    max_calls: constraints.max_calls ?? null,
    rate_limit_per_min: constraints.rate_limit_per_min ?? null,
  };
}

const CLAIM_NAMES = new Set(["iss", "sub", "capabilities", "constraints", "iat", "exp", "jti", "dlg", "prf"]);
const CONSTRAINT_NAMES = new Set(["max_calls", "max_amount_usd", "rate_limit_per_min", "allowed_params"]);

function isPlainObject(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** True for plain JSON: null, booleans, strings, finite numbers, arrays and
 * plain objects of them. */
export function isJsonValue(value) {
  if (value === null || typeof value === "string" || typeof value === "boolean") return true;
  if (typeof value === "number") return Number.isFinite(value);
  if (Array.isArray(value)) return value.every(isJsonValue);
  if (typeof value === "object") {
    const proto = Object.getPrototypeOf(value);
    return (proto === Object.prototype || proto === null) && Object.values(value).every(isJsonValue);
  }
  return false;
}

/** Structural JSON equality that keeps JSON types apart (`true` never equals
 * `1`, missing never equals `null`) and ignores object key order. Used for
 * `allowed_params` pins, matching the reference SDK. */
export function jsonValuesEqual(actual, expected) {
  if (expected === null || typeof expected !== "object") return typeof actual === typeof expected && actual === expected;
  if (Array.isArray(expected)) {
    return Array.isArray(actual) && actual.length === expected.length && expected.every((item, i) => jsonValuesEqual(actual[i], item));
  }
  if (!isPlainObject(actual)) return false;
  const keys = Object.keys(expected);
  return Object.keys(actual).length === keys.length && keys.every((key) => Object.hasOwn(actual, key) && jsonValuesEqual(actual[key], expected[key]));
}

function limitError(name, value, kind) {
  if (kind === "amount") {
    if (typeof value !== "number" || !Number.isFinite(value) || value < 0) return `${name} must be a finite, non-negative number`;
  } else if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 1) {
    return `${name} must be an integer >= 1`;
  }
  return null;
}

function constraintsError(c) {
  if (!isPlainObject(c)) return "'constraints' must be a JSON object";
  for (const key of Object.keys(c)) if (!CONSTRAINT_NAMES.has(key)) return `unknown constraint '${key}'`;
  for (const [name, kind] of [["max_calls", "count"], ["max_amount_usd", "amount"], ["rate_limit_per_min", "count"]]) {
    if (c[name] != null) {
      const error = limitError(name, c[name], kind);
      if (error) return error;
    }
  }
  if (c.allowed_params != null && (!isPlainObject(c.allowed_params) || !isJsonValue(c.allowed_params))) {
    return "'allowed_params' must be a JSON object";
  }
  return null;
}

function claimsError(claims) {
  if (!isPlainObject(claims)) return "Token payload is not a JSON object";
  for (const key of Object.keys(claims)) if (!CLAIM_NAMES.has(key)) return `unknown claim '${key}'`;
  for (const key of ["iss", "sub", "jti"]) {
    if (typeof claims[key] !== "string" || (key !== "jti" && !claims[key])) return `'${key}' must be a ${key === "jti" ? "" : "non-empty "}string`;
  }
  if (!Array.isArray(claims.capabilities) || claims.capabilities.length === 0 || !claims.capabilities.every((c) => typeof c === "string" && c)) {
    return "'capabilities' must be a non-empty array of non-empty strings";
  }
  if (!Number.isSafeInteger(claims.iat) || !Number.isSafeInteger(claims.exp)) return "'iat'/'exp' must be integers";
  for (const key of ["dlg", "prf"]) {
    if (claims[key] !== undefined && (typeof claims[key] !== "string" || !claims[key])) return `'${key}' must be a non-empty string when present`;
  }
  return constraintsError(claims.constraints ?? {});
}

/** Decode a token WITHOUT verifying its signature, validating the claims
 * schema (SPEC.md section 4 step 4): missing, extra and mistyped fields are
 * rejected, exactly as the reference SDK rejects them. */
export function parse(token) {
  if (typeof token !== "string") fail("MALFORMED_TOKEN", "Token must be a string");
  const parts = token.split(".");
  if (parts.length !== 3) fail("MALFORMED_TOKEN", `Expected 3 dot-separated parts, got ${parts.length}`);
  let header;
  let claims;
  try {
    header = JSON.parse(b64urlDecode(parts[0]).toString("utf8"));
    claims = JSON.parse(b64urlDecode(parts[1]).toString("utf8"));
    b64urlDecode(parts[2]);
  } catch {
    fail("MALFORMED_TOKEN", "Token segments are not valid base64url JSON");
  }
  if (!isPlainObject(header) || header.typ !== TOKEN_TYPE || header.alg !== ALG) fail("MALFORMED_TOKEN", "Unsupported token header");
  const error = claimsError(claims);
  if (error) fail("MALFORMED_TOKEN", `Invalid claims schema: ${error}`);
  claims.constraints = emptyConstraints(claims.constraints ?? {});
  return { header, claims, signingInput: `${parts[0]}.${parts[1]}` };
}

function kidBytes(header) {
  if (typeof header.kid !== "string" || !header.kid) fail("MALFORMED_TOKEN", "Token header is missing kid");
  let raw;
  try {
    raw = b64urlDecode(header.kid);
  } catch {
    fail("MALFORMED_TOKEN", "Token kid is not valid base64url");
  }
  if (raw.length !== 32) fail("MALFORMED_TOKEN", "Token kid is not a 32-byte Ed25519 public key");
  return raw;
}

function sameKey(left, right) {
  return Buffer.from(left).equals(Buffer.from(right));
}

function verifyKidAndSignature(header, claims, signingInput, signature, { publicKey, registry, holder }) {
  const kid = kidBytes(header);
  if (registry) {
    const trusted = holder ? registry.holderKeysFor(claims.iss) : registry.keysFor(claims.iss);
    if (!trusted.some((key) => sameKey(key, kid))) {
      fail("INVALID_SIGNATURE", `Token kid is not a trusted key for issuer '${claims.iss}'`);
    }
    if (!verifyEd25519(null, Buffer.from(signingInput), publicKeyFromRaw(kid), signature)) {
      fail("INVALID_SIGNATURE", "Ed25519 signature verification failed");
    }
    return;
  }
  if (holder) fail("DELEGATION_VIOLATION", "Delegated tokens require a key registry containing the root issuer and the delegate");
  if (!publicKey) throw new Error("Pass exactly one of publicKey or registry");
  if (!sameKey(publicKey, kid)) fail("INVALID_SIGNATURE", "Token kid does not match the trusted issuer public key");
  if (!verifyEd25519(null, Buffer.from(signingInput), publicKeyFromRaw(publicKey), signature)) {
    fail("INVALID_SIGNATURE", "Ed25519 signature verification failed");
  }
}

export function checkLifetime({ iat, exp, leewaySeconds = 2, now }) {
  if (exp - iat > MAX_TTL_SECONDS) fail("TOKEN_EXPIRED", `Token TTL ${exp - iat}s exceeds max ${MAX_TTL_SECONDS}s`);
  if (now < iat - leewaySeconds) fail("TOKEN_NOT_YET_VALID", `Token not valid until ${iat}`);
  if (now > exp + leewaySeconds) fail("TOKEN_EXPIRED", `Token expired at ${exp}`);
}

function isThenable(value) {
  return value != null && typeof value.then === "function";
}

/** `verify` is synchronous, so a store must answer synchronously: a Promise
 * would be truthy (always revoked) or, worse, settle after the tool ran. */
// A store written for the old `isRevoked(jti)` API would read the issuer as
// the jti and silently miss every revocation, so refuse it loudly.
function requireIssuerBoundStore(store) {
  if (typeof store.isRevoked === "function" && store.isRevoked.length === 1) {
    throw new TypeError("revocationStore.isRevoked must take (iss, jti); a one-argument isRevoked(jti) store predates issuer-bound revocation");
  }
}

function syncRevoked(store, iss, jti) {
  if (!store) return false;
  requireIssuerBoundStore(store);
  const answer = store.isRevoked(iss, jti);
  if (isThenable(answer)) {
    answer.then(undefined, () => {});
    throw new TypeError("revocationStore.isRevoked must return a boolean synchronously in the JavaScript SDK");
  }
  return answer === true;
}

/** Usage must be reserved before the tool runs. A tracker that returns a
 * Promise could refuse only after `guard` had already called the tool. */
function syncReserve(result) {
  if (isThenable(result)) {
    result.then(undefined, () => {});
    fail("CONSTRAINT_VIOLATION", "Usage trackers must reserve synchronously and throw on refusal; this one returned a Promise");
  }
}

function resolveLeeway(options) {
  const leeway = options.leewaySeconds ?? 2;
  if (!Number.isInteger(leeway) || leeway < 0 || leeway > MAX_LEEWAY_SECONDS) {
    throw new RangeError(`leewaySeconds must be an integer from 0 to ${MAX_LEEWAY_SECONDS}`);
  }
  return leeway;
}

function verifyCore(token, options, holder) {
  const { header, claims, signingInput } = parse(token);
  const signature = b64urlDecode(token.split(".")[2]);
  verifyKidAndSignature(header, claims, signingInput, signature, { ...options, holder });
  const now = options.now ?? Math.floor(Date.now() / 1000);
  checkLifetime({ iat: claims.iat, exp: claims.exp, leewaySeconds: resolveLeeway(options), now });
  if (syncRevoked(options.revocationStore, claims.jti)) fail("TOKEN_REVOKED", `Token '${claims.jti}' has been revoked`);
  const ceiling = options.registry?.ceilingFor(claims.iss);
  if (ceiling) assertWithinCeiling(claims, ceiling);
  const ceiling = options.registry?.ceilingFor(claims.iss);
  if (ceiling) assertWithinCeiling(claims, ceiling);
  return claims;
}

export function capabilityCovered(capability, granted) {
  return granted.some((item) => item === capability || (item.endsWith(":*") && capability.startsWith(item.slice(0, -1))));
}

function limitIsWider(child, parent) {
  if (parent == null) return false;
  if (child == null || !Number.isFinite(child)) return true;
  return child > parent;
}

function assertAttenuated(parent, child) {
  if (parent.prf) fail("DELEGATION_VIOLATION", "Only one delegation hop is allowed");
  if (!parent.dlg || parent.dlg !== child.iss) {
    fail("DELEGATION_VIOLATION", `Parent token does not authorize '${child.iss}' to attenuate it`);
  }
  if (child.dlg) fail("DELEGATION_VIOLATION", "An attenuated token cannot itself be delegated further");
  if (child.sub !== parent.sub) fail("DELEGATION_VIOLATION", "Attenuated token retargets audience");
  if (child.iat < parent.iat || child.exp > parent.exp) {
    fail("DELEGATION_VIOLATION", "Attenuated token lifetime is outside the parent token's lifetime");
  }
  for (const capability of child.capabilities) {
    if (!capabilityCovered(capability, parent.capabilities)) {
      fail("DELEGATION_VIOLATION", `Attenuated capability '${capability}' exceeds the parent grant`);
    }
  }
  const parentConstraints = parent.constraints ?? {};
  const childConstraints = child.constraints ?? {};
  for (const name of ["max_calls", "max_amount_usd", "rate_limit_per_min"]) {
    if (limitIsWider(childConstraints[name], parentConstraints[name])) {
      fail("DELEGATION_VIOLATION", `Attenuated ${name} widens the parent limit`);
    }
  }
  const childPins = childConstraints.allowed_params ?? {};
  for (const [key, expected] of Object.entries(parentConstraints.allowed_params ?? {})) {
    if (!Object.hasOwn(childPins, key) || !jsonValuesEqual(childPins[key], expected)) {
      fail("DELEGATION_VIOLATION", `Attenuated token drops or changes pinned parameter '${key}'`);
    }
  }
}

export function verify(token, options = {}) {
  resolveLeeway(options);
  const preview = parse(token).claims;
  if (preview.prf && !options.registry) {
    fail("DELEGATION_VIOLATION", "Delegated tokens require a key registry containing the root issuer and the delegate");
  }
  const hasTrust = Boolean(options.publicKey) !== Boolean(options.registry);
  if (!hasTrust) throw new Error("Pass exactly one of publicKey or registry");
  const claims = verifyCore(token, options, Boolean(preview.prf));
  if (options.audience != null && claims.sub !== options.audience) {
    fail("AUDIENCE_MISMATCH", `Token audience '${claims.sub}' does not match '${options.audience}'`);
  }
  if (claims.prf) {
    const parentPreview = parse(claims.prf).claims;
    if (parentPreview.prf) fail("DELEGATION_VIOLATION", "Only one delegation hop is allowed");
    const parent = verifyCore(claims.prf, options, false);
    assertAttenuated(parent, claims);
    recheckLifetime(parent, options);
  } else if (claims.dlg) {
    fail("DELEGATION_VIOLATION", "A delegable token cannot be presented to a tool; attenuate it first");
  }
  // A store purges on its own clock after our lifetime sample, so a token
  // that crossed exp + leeway during the lookup could read as unrevoked.
  recheckLifetime(claims, options);
  return claims;
}

function recheckLifetime(claims, options) {
  const now = options.now ?? Math.floor(Date.now() / 1000);
  checkLifetime({ iat: claims.iat, exp: claims.exp, leewaySeconds: resolveLeeway(options), now });
}

/** Mint one narrower child of `parent` (SPEC.md section 12). With a
 * `revocationStore`, a revoked parent is refused, and a store that can
 * `link` records the child so revoking the parent's tree revokes it. */
export function attenuate({ privateKey, parent, iss, capabilities, constraints, ttlSeconds = 10, revocationStore }) {
  requireTtl(ttlSeconds);
  requireRequestFields({ iss, capabilities });
  const parentClaims = parse(parent).claims;
  const now = Math.floor(Date.now() / 1000);
  checkLifetime({ iat: parentClaims.iat, exp: parentClaims.exp, leewaySeconds: 0, now });
  if (syncRevoked(revocationStore, parentClaims.iss, parentClaims.jti)) fail("TOKEN_REVOKED", `Parent token '${parentClaims.jti}' has been revoked`);
  const child = {
    iss,
    sub: parentClaims.sub,
    capabilities: [...capabilities],
    constraints: validatedConstraints(constraints),
    iat: now,
    exp: now + ttlSeconds,
    jti: b64urlEncode(randomBytes(16)),
    prf: parent,
  };
  assertAttenuated(parentClaims, child);
  const token = signToken(Buffer.from(privateKey), child);
  if (typeof revocationStore?.link === "function") {
    const linked = revocationStore.link({
      parentIss: parentClaims.iss,
      parentJti: parentClaims.jti,
      childIss: child.iss,
      childJti: child.jti,
      childExpiresAt: child.exp,
    });
    if (isThenable(linked)) {
      linked.then(undefined, () => {});
      throw new TypeError("revocationStore.link must complete synchronously in the JavaScript SDK; the child was not returned");
    }
  }
  // A slow store hook can run past either lifetime; never hand back a child
  // that a verifier would already reject.
  const after = Math.floor(Date.now() / 1000);
  checkLifetime({ iat: parentClaims.iat, exp: parentClaims.exp, leewaySeconds: 0, now: after });
  checkLifetime({ iat: child.iat, exp: child.exp, leewaySeconds: 0, now: after });
  return token;
}

export class KeyRegistry {
  constructor() {
    this.roots = new Map();
    this.holders = new Map();
    this.ceilings = new Map();
  }

  /** `ceiling`, when given, is also set as the issuer's ceiling (see
   * `setCeiling`); omitting it keeps any ceiling already set. */
  register(iss, publicKey, { rotate = false, ceiling } = {}) {
    const key = Buffer.from(publicKey);
    if (ceiling) this.ceilings.set(iss, validateCeiling(ceiling));
    const existing = this.roots.get(iss) ?? [];
    if (rotate && existing.length) {
      this.roots.set(iss, [key, ...existing.filter((item) => !item.equals(key))]);
    } else {
      this.roots.set(iss, [key]);
    }
  }

  registerHolder(iss, publicKey, { ceiling } = {}) {
    const key = Buffer.from(publicKey);
    if (ceiling) this.ceilings.set(iss, validateCeiling(ceiling));
    const existing = (this.holders.get(iss) ?? []).filter((item) => !item.equals(key));
    this.holders.set(iss, [key, ...existing]);
  }

  /** Stop trusting one root key for `iss` immediately. */
  revoke(iss, publicKey) {
    removeKey(this.roots, iss, publicKey);
  }

  /** Stop trusting one holder key for `iss` immediately. */
  revokeHolder(iss, publicKey) {
    removeKey(this.holders, iss, publicKey);
  }

  /** Stop trusting every root and holder key for `iss`, and drop its ceiling. */
  revokeIssuer(iss) {
    this.roots.delete(iss);
    this.holders.delete(iss);
    this.ceilings.delete(iss);
  }

  /** Register the most `iss` may ever authorize (SPEC.md section 14.6): a
   * grant from `fromAuthorizationDetails`. With one set, `verify` rejects
   * any token for `iss` (root or holder) outside it with POLICY_VIOLATION.
   * `null` removes it. */
  setCeiling(iss, ceiling) {
    if (ceiling === null) this.ceilings.delete(iss);
    else this.ceilings.set(iss, validateCeiling(ceiling));
  }

  ceilingFor(iss) {
    return this.ceilings.get(iss);
  }

  isKnown(iss) {
    return (this.roots.get(iss)?.length ?? 0) > 0;
  }

  keysFor(iss) {
    const keys = this.roots.get(iss);
    if (!keys?.length) fail("UNKNOWN_ISSUER", `No trusted key registered for issuer '${iss}'`);
    return keys;
  }

  holderKeysFor(iss) {
    const keys = this.holders.get(iss);
    if (!keys?.length) fail("UNKNOWN_ISSUER", `No holder key registered for delegate '${iss}'`);
    return keys;
  }
}

function removeKey(map, iss, publicKey) {
  const key = Buffer.from(publicKey);
  const remaining = (map.get(iss) ?? []).filter((item) => !item.equals(key));
  if (remaining.length) map.set(iss, remaining);
  else map.delete(iss);
}

export class Grant {
  constructor(fields) {
    this.iss = fields.iss;
    this.sub = fields.sub;
    this.capabilities = [...fields.capabilities];
    this.maxTtlSeconds = fields.maxTtlSeconds ?? MAX_TTL_SECONDS;
    this.maxCalls = fields.maxCalls ?? null;
    this.maxAmountUsd = fields.maxAmountUsd ?? null;
    this.rateLimitPerMin = fields.rateLimitPerMin ?? null;
    this.delegates = [...(fields.delegates ?? [])];
    this.pinnedParams = { ...(fields.pinnedParams ?? {}) };
    if (!this.iss || !this.sub || this.capabilities.length === 0) throw new Error("Grant requires iss, sub, and capabilities");
    if (!Number.isInteger(this.maxTtlSeconds) || this.maxTtlSeconds <= 0 || this.maxTtlSeconds > MAX_TTL_SECONDS) {
      throw new Error(`maxTtlSeconds must be an integer from 1 to ${MAX_TTL_SECONDS}`);
    }
    for (const [name, value, kind] of [["maxCalls", this.maxCalls, "count"], ["maxAmountUsd", this.maxAmountUsd, "amount"], ["rateLimitPerMin", this.rateLimitPerMin, "count"]]) {
      if (value != null) {
        const error = limitError(name, value, kind);
        if (error) throw new RangeError(error);
      }
    }
    if (!this.delegates.every((d) => typeof d === "string" && d)) throw new TypeError("delegates must be non-empty strings");
    if (!isPlainObject(this.pinnedParams) || !isJsonValue(this.pinnedParams)) throw new TypeError("pinnedParams must be a plain object of JSON values");
  }
}

export class IssuerPolicy {
  constructor(grants = []) {
    this.grants = [...grants];
  }

  check({ iss, sub, capabilities, constraints = {}, ttlSeconds, dlg }) {
    const candidates = this.grants.filter((grant) => grant.iss === iss && grant.sub === sub);
    if (!candidates.length) fail("POLICY_VIOLATION", `No grant allows '${iss}' to issue tokens for '${sub}'`);
    const reasons = [];
    for (const grant of candidates) {
      const reason = grantDenies(grant, { capabilities, constraints, ttlSeconds, dlg });
      if (!reason) return;
      reasons.push(reason);
    }
    fail("POLICY_VIOLATION", reasons.join("; "));
  }
}

function grantDenies(grant, { capabilities, constraints, ttlSeconds, dlg }) {
  for (const capability of capabilities) {
    if (!capabilityCovered(capability, grant.capabilities)) {
      return `Capability '${capability}' exceeds the grant for '${grant.iss}' -> '${grant.sub}'`;
    }
  }
  if (ttlSeconds > grant.maxTtlSeconds) return `ttlSeconds ${ttlSeconds} exceeds grant ceiling ${grant.maxTtlSeconds}`;
  if (limitIsWider(constraints.max_calls, grant.maxCalls)) return "max_calls exceeds the grant ceiling";
  if (limitIsWider(constraints.max_amount_usd, grant.maxAmountUsd)) return "max_amount_usd exceeds the grant ceiling";
  if (limitIsWider(constraints.rate_limit_per_min, grant.rateLimitPerMin)) return "rate_limit_per_min exceeds the grant ceiling";
  const pins = constraints.allowed_params ?? {};
  for (const [key, expected] of Object.entries(grant.pinnedParams)) {
    if (!Object.hasOwn(pins, key) || !jsonValuesEqual(pins[key], expected)) return `Issued token does not pin '${key}'`;
  }
  if (dlg != null && !grant.delegates.includes(dlg)) return `Grant does not allow delegation to '${dlg}'`;
  return null;
}

/** Kept past `exp` so a call accepted at the leeway boundary still sees its
 * usage record. */
const USAGE_RETENTION_AFTER_EXP_SECONDS = 3;

/** The key a usage record is filed under: the token's issuer and `jti`.
 * A `jti` is chosen by whoever signs the token, so a delegate could copy
 * another grant's parent `jti` into its own child and spend that parent's
 * allowance. The issuer is authenticated by the signature and a delegate can
 * never sign as the root issuer, so binding the record to both keeps every
 * grant's counters out of other signers' reach. The key is
 * `tokenKey(iss, jti)`, so no two (iss, jti) pairs share a key. */
export function usageKey(claims) {
  return tokenKey(claims.iss, claims.jti);
}

/** Process-local usage tracker keyed by issuer and `jti`, matching the reference SDK's
 * `UsageTracker`. Every limit is checked before anything is recorded, so a
 * denied call changes nothing. Implement the same two methods over a shared
 * store when more than one process verifies the same tokens. */
export class UsageTracker {
  constructor({ now } = {}) {
    this.usage = new Map();
    this.now = now ?? (() => Date.now() / 1000);
  }

  checkAndRecord(claims, amount = 0) {
    this.checkAndRecordChain([claims], amount);
  }

  /** For a delegated token pass `[parent, child]`: all children of one parent
   * share the parent's record, so a delegate cannot mint siblings to multiply
   * the parent's call, budget or rate allowance. */
  checkAndRecordChain(chain, amount = 0) {
    if (!chain.length) throw new RangeError("chain must contain at least one token");
    if (new Set(chain.map(usageKey)).size !== chain.length) {
      fail("CONSTRAINT_VIOLATION", "Delegation token IDs must be distinct");
    }
    const spend = validatedAmount(amount);
    const now = this.now();
    for (const claims of chain) {
      if (now >= claims.exp + USAGE_RETENTION_AFTER_EXP_SECONDS) fail("TOKEN_EXPIRED", `Token ${claims.jti} expired before its usage could be recorded`);
    }
    for (const [key, record] of this.usage) if (record.expiresAt <= now) this.usage.delete(key);
    const pending = [];
    for (const claims of chain) {
      const record = this.usage.get(usageKey(claims)) ?? { calls: 0, spent: 0, timestamps: [], expiresAt: 0 };
      const c = claims.constraints ?? {};
      // Timestamps are kept only for a rate-limited token, so a large call
      // allowance never costs a scan of its whole history.
      const recent = c.rate_limit_per_min == null ? [] : record.timestamps.filter((t) => t >= now - 60);
      if (c.max_calls != null && record.calls + 1 > c.max_calls) {
        fail("CONSTRAINT_VIOLATION", `Token ${claims.jti} already used ${record.calls}/${c.max_calls} calls`);
      }
      if (c.max_amount_usd != null && record.spent + spend > c.max_amount_usd) {
        fail("CONSTRAINT_VIOLATION", `Amount ${spend} would exceed the remaining budget of ${c.max_amount_usd - record.spent}`);
      }
      if (c.rate_limit_per_min != null && recent.length + 1 > c.rate_limit_per_min) {
        fail("CONSTRAINT_VIOLATION", `Rate limit exceeded: ${recent.length}/${c.rate_limit_per_min} calls in last 60s`);
      }
      pending.push([claims, record, recent]);
    }
    for (const [claims, record, recent] of pending) {
      record.calls += 1;
      record.spent += spend;
      if (claims.constraints?.rate_limit_per_min != null) record.timestamps = [...recent, now];
      record.expiresAt = Math.max(record.expiresAt, claims.exp + USAGE_RETENTION_AFTER_EXP_SECONDS);
      this.usage.set(usageKey(claims), record);
    }
  }
}

/** A finite, non-negative number; NaN, Infinity, negatives, booleans and
 * strings would each corrupt or bypass a budget. */
export function validatedAmount(amount) {
  if (typeof amount !== "number" || !Number.isFinite(amount) || amount < 0) {
    fail("CONSTRAINT_VIOLATION", `Amount ${String(amount)} is not a finite, non-negative number`);
  }
  return amount;
}

function statefulLimits(claims) {
  return ["max_calls", "max_amount_usd", "rate_limit_per_min"].filter((name) => claims.constraints?.[name] != null);
}

/** Verify a token and enforce everything it declares before a tool runs.
 * Fails closed: pinned params with no `params`, a budget with no `amount`,
 * and stateful limits with no `tracker` are all rejected. A delegated call
 * is charged against the parent's allowance too. */
export function verifyAndCheck(token, options = {}) {
  const claims = verify(token, options);
  if (options.requiredCapability && !capabilityCovered(options.requiredCapability, claims.capabilities)) {
    fail("CAPABILITY_VIOLATION", `Token does not grant capability '${options.requiredCapability}'`);
  }
  const allowed = claims.constraints?.allowed_params ?? {};
  if (options.params) {
    for (const [key, expected] of Object.entries(allowed)) {
      if (!Object.hasOwn(options.params, key) || !jsonValuesEqual(options.params[key], expected)) {
        fail("CONSTRAINT_VIOLATION", `Parameter '${key}' does not match required value`);
      }
    }
  } else if (Object.keys(allowed).length) {
    fail("CONSTRAINT_VIOLATION", "Token pins parameters but no call params were supplied to check them against");
  }
  const parent = claims.prf ? parse(claims.prf).claims : null;
  const own = statefulLimits(claims);
  const inherited = parent ? statefulLimits(parent) : [];
  if ((own.length || inherited.length) && !options.tracker) {
    fail("CONSTRAINT_VIOLATION", `Token declares ${(own.length ? own : inherited).join(", ")} but no usage tracker was provided`);
  }
  const budgeted = claims.constraints?.max_amount_usd != null || parent?.constraints?.max_amount_usd != null;
  if (budgeted && options.amount == null) {
    fail("CONSTRAINT_VIOLATION", "Token declares max_amount_usd but the call supplied no amount");
  }
  const amount = options.amount == null ? 0 : validatedAmount(options.amount);
  if (options.tracker) {
    if (parent && inherited.length) {
      if (typeof options.tracker.checkAndRecordChain !== "function") {
        fail("CONSTRAINT_VIOLATION", "The parent token has stateful limits; the tracker must support checkAndRecordChain");
      }
      syncReserve(options.tracker.checkAndRecordChain([parent, claims], amount));
    } else {
      syncReserve(options.tracker.checkAndRecord(claims, amount));
    }
  }
  return claims;
}

export function useToken(token, fn) {
  if (typeof token !== "string" || !token) throw new Error("token must be a non-empty string");
  return tokenContext.run(token, fn);
}

export function currentToken() {
  return tokenContext.getStore() ?? null;
}

export function guard(fn, options) {
  const audience = options.audience ?? options.capability;
  return (args = {}) => {
    const token = args.token || currentToken();
    if (!token) fail("CAPABILITY_VIOLATION", "No JCT supplied");
    const params = { ...args };
    delete params.token;
    verifyAndCheck(token, {
      publicKey: options.publicKey,
      registry: options.registry,
      revocationStore: options.revocationStore,
      leewaySeconds: options.leewaySeconds,
      audience,
      requiredCapability: options.capability,
      params,
      tracker: options.tracker,
      amount: options.amountArg ? params[options.amountArg] : undefined,
      now: options.now,
    });
    return fn(params);
  };
}

/** The key a revocation is stored under: the token's issuer and `jti`.
 * A `jti` is chosen by whoever signs the token, so a delegate could give its
 * own child another grant's `jti`. Keying by `jti` alone would then let
 * revoking that child, or the delegate's tree, revoke the other grant's token
 * too. The issuer is authenticated by the signature and length-prefixed here,
 * so no two (iss, jti) pairs share a key. The prefix counts UTF-8 bytes, so
 * every SDK files the same issuer under the same key (SPEC.md section 9). */
export function tokenKey(iss, jti) {
  if (typeof iss !== "string" || iss === "") throw new TypeError("iss must be a non-empty string");
  if (typeof jti !== "string") throw new TypeError("jti must be a string");
  return `${UTF8.encode(iss).length}:${iss}:${jti}`;
}

const UTF8 = new TextEncoder();

/** Process-local revocation store with automatic expiry, matching the
 * reference SDK's `InMemoryRevocationStore` (SPEC.md section 9). A token is
 * named by its issuer and `jti` together. */
export class InMemoryRevocationStore {
  constructor({ now } = {}) {
    this.revoked = new Map();
    this.now = now ?? (() => Date.now() / 1000);
  }

  purgeExpired(now) {
    for (const [key, expiresAt] of this.revoked) if (expiresAt <= now) this.revoked.delete(key);
  }

  markRevoked(key, expiresAt, now) {
    const until = expiresAt + REVOCATION_RETENTION_SECONDS;
    if (until <= now) return;
    this.revoked.set(key, Math.max(until, this.revoked.get(key) ?? 0));
  }

  /** Revoke the token `(iss, jti)` until its signed Unix expiry time (seconds). */
  revoke(iss, jti, { expiresAt } = {}) {
    const key = tokenKey(iss, jti);
    const now = this.now();
    this.purgeExpired(now);
    this.markRevoked(key, expiresAt, now);
  }

  isRevoked(iss, jti) {
    const key = tokenKey(iss, jti);
    this.purgeExpired(this.now());
    return this.revoked.has(key);
  }
}

/** Tracks delegation ancestry so `revokeTree` revokes a token and every
 * child linked to it. A child linked after its parent was revoked is
 * revoked immediately. */
export class InMemoryDelegationRevocationStore extends InMemoryRevocationStore {
  constructor(options) {
    super(options);
    this.children = new Map();
  }

  purgeExpired(now) {
    super.purgeExpired(now);
    for (const [parentKey, kids] of this.children) {
      for (const [childKey, expiresAt] of kids) if (expiresAt + REVOCATION_RETENTION_SECONDS <= now) kids.delete(childKey);
      if (!kids.size) this.children.delete(parentKey);
    }
  }

  /** Record that the child token was derived from the parent token:
   * `link({ parentIss, parentJti, childIss, childJti, childExpiresAt })`. */
  link(options) {
    if (options === null || typeof options !== "object") throw new TypeError("link takes one options object");
    const { parentIss, parentJti, childIss, childJti, childExpiresAt } = options;
    const parentKey = tokenKey(parentIss, parentJti);
    const childKey = tokenKey(childIss, childJti);
    const now = this.now();
    this.purgeExpired(now);
    if (childExpiresAt + REVOCATION_RETENTION_SECONDS <= now) return;
    const kids = this.children.get(parentKey) ?? new Map();
    kids.set(childKey, Math.max(childExpiresAt, kids.get(childKey) ?? 0));
    this.children.set(parentKey, kids);
    if (this.revoked.has(parentKey)) this.revokeTreeByKey(childKey, childExpiresAt, now);
  }

  revokeTree(iss, jti, { expiresAt } = {}) {
    const key = tokenKey(iss, jti);
    const now = this.now();
    this.purgeExpired(now);
    this.revokeTreeByKey(key, expiresAt, now);
  }

  revokeTreeByKey(key, expiresAt, now) {
    const pending = [[key, expiresAt]];
    const seen = new Set();
    while (pending.length) {
      const [current, currentExpiry] = pending.pop();
      if (seen.has(current)) continue;
      seen.add(current);
      this.markRevoked(current, currentExpiry, now);
      for (const child of this.children.get(current) ?? []) pending.push(child);
    }
  }
}

/** Signs tokens with one Ed25519 seed, refusing anything outside `policy`
 * when one is given (the reference SDK's `TokenIssuer`). */
export class TokenIssuer {
  constructor({ privateKey, policy } = {}) {
    if (Buffer.from(privateKey ?? []).length !== 32) throw new Error("privateKey must be a 32-byte Ed25519 seed");
    this.privateKey = Buffer.from(privateKey);
    this.policy = policy ?? null;
  }

  issue({ iss, sub, capabilities, constraints = {}, ttlSeconds = 10, dlg }) {
    this.policy?.check({ iss, sub, capabilities, constraints, ttlSeconds, dlg });
    return issue({ privateKey: this.privateKey, iss, sub, capabilities, constraints, ttlSeconds, dlg });
  }

  attenuate(parent, { iss, capabilities, constraints = {}, ttlSeconds = 10, revocationStore }) {
    const { sub } = parse(parent).claims;
    this.policy?.check({ iss, sub, capabilities, constraints, ttlSeconds });
    return attenuate({ privateKey: this.privateKey, parent, iss, capabilities, constraints, ttlSeconds, revocationStore });
  }
}

// ---------------------------------------------------------------------------
// OAuth 2.0 Rich Authorization Requests (RFC 9396) profile, SPEC.md section
// 14. Same behavior as swarmauth/rar.py and ts/src/rar.ts, checked against
// spec/test-vectors/rar-vectors.json. Grants use the wire (snake_case)
// constraint names this SDK already uses for claims.

export const RAR_TYPE = "https://waspdrey.github.io/swarmauth/rar/capability/v1";
export const AMOUNT_CURRENCY = "USD";
const RAR_FIELDS = new Set(["type", "locations", "actions", "limits", "params", "delegation", "parent", "approval", "purpose", "accountable_owner", "exclusions"]);
const RAR_LIMIT_FIELDS = new Set(["max_calls", "max_amount", "rate_limit_per_min"]);
const AMOUNT_TEXT = /^(0|[1-9][0-9]*)(\.[0-9]+)?$/;
const HEX_SHA256 = /^[0-9a-f]{64}$/;

function rarFail(message) {
  fail("INVALID_AUTHORIZATION_DETAILS", message);
}

/** Decimal string for an amount: shortest round-trip digits, positional,
 * at least one digit after the point. */
export function formatAmount(value) {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) rarFail("amount must be a finite, non-negative number");
  if (value === 0) return "0.0";
  const [mantissa, expText] = value.toExponential().split("e");
  const exponent = Number(expText);
  const digits = mantissa.replace(".", "");
  if (exponent < 0) return `0.${"0".repeat(-exponent - 1)}${digits}`;
  const intLen = exponent + 1;
  if (digits.length <= intLen) return `${digits}${"0".repeat(intLen - digits.length)}.0`;
  return `${digits.slice(0, intLen)}.${digits.slice(intLen)}`;
}

export function parseAmount(text) {
  if (typeof text !== "string" || !AMOUNT_TEXT.test(text)) rarFail("limits.max_amount.amount must be a plain decimal string");
  const value = Number(text);
  if (!Number.isFinite(value)) rarFail("limits.max_amount.amount is out of range");
  return value;
}

export function parentTokenHash(parentToken) {
  return createHash("sha256").update(parentToken, "ascii").digest("hex");
}

/** Serialize a grant (as returned by `fromAuthorizationDetails`) to its wire object. */
export function grantToAuthorizationDetails(grant) {
  const out = { type: RAR_TYPE };
  if (grant.locations.length) out.locations = [...grant.locations];
  out.actions = [...grant.actions];
  const c = grant.constraints;
  const limits = {};
  if (c.max_calls != null) limits.max_calls = c.max_calls;
  if (c.max_amount_usd != null) limits.max_amount = { currency: AMOUNT_CURRENCY, amount: formatAmount(c.max_amount_usd) };
  if (c.rate_limit_per_min != null) limits.rate_limit_per_min = c.rate_limit_per_min;
  if (Object.keys(limits).length) out.limits = limits;
  if (Object.keys(c.allowed_params ?? {}).length) out.params = { ...c.allowed_params };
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
 * Pass claims returned by `verify`. */
export function toAuthorizationDetails(claims, { approvalCallHash, purpose, accountableOwner, exclusions } = {}) {
  if (approvalCallHash !== undefined && (typeof approvalCallHash !== "string" || !HEX_SHA256.test(approvalCallHash))) {
    rarFail("approvalCallHash must be 64 lowercase hex characters");
  }
  const grant = {
    actions: [...claims.capabilities],
    locations: [claims.sub],
    constraints: emptyConstraints(claims.constraints ?? {}),
    approvalRequired: approvalCallHash !== undefined,
    exclusions: exclusions?.length ? rarStringList(exclusions, "exclusions") : [],
  };
  if (claims.dlg !== undefined) grant.delegate = claims.dlg;
  if (claims.prf !== undefined) {
    const parent = parse(claims.prf).claims;
    grant.parent = { iss: parent.iss, jti: parent.jti, tokenHash: parentTokenHash(claims.prf) };
  }
  if (approvalCallHash !== undefined) grant.approvalCallHash = approvalCallHash;
  if (purpose !== undefined) grant.purpose = rarText(purpose, "purpose");
  if (accountableOwner !== undefined) grant.accountableOwner = rarText(accountableOwner, "accountable_owner");
  return grantToAuthorizationDetails(grant);
}

function rarStringList(value, name) {
  if (!Array.isArray(value) || value.length === 0) rarFail(`${name} must be a non-empty array of strings`);
  if (value.some((item) => typeof item !== "string" || !item)) rarFail(`${name} must contain only non-empty strings`);
  if (new Set(value).size !== value.length) rarFail(`${name} must not contain duplicates`);
  return [...value];
}

function rarText(value, name) {
  if (typeof value !== "string" || !value) rarFail(`${name} must be a non-empty string`);
  return value;
}

function rarCount(value, name) {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 1) rarFail(`${name} must be an integer >= 1`);
  return value;
}

function exactKeys(value, keys) {
  const names = Object.keys(value);
  return names.length === keys.length && keys.every((key) => Object.hasOwn(value, key));
}

/** Parse one SwarmAuth object, or pick the one SwarmAuth object out of an
 * authorization_details array. Unknown fields reject the whole object. */
export function fromAuthorizationDetails(value) {
  if (Array.isArray(value)) {
    if (value.some((item) => !isPlainObject(item) || typeof item.type !== "string")) {
      rarFail("every authorization_details entry must be an object with a string type");
    }
    const ours = value.filter((item) => item.type === RAR_TYPE);
    if (ours.length !== 1) rarFail(`expected exactly one authorization_details object of type ${RAR_TYPE}, found ${ours.length}`);
    return parseRarObject(ours[0]);
  }
  if (isPlainObject(value)) return parseRarObject(value);
  return rarFail("authorization_details must be an object or an array of objects");
}

function parseRarObject(value) {
  if (value.type !== RAR_TYPE) rarFail(`authorization_details type must be ${RAR_TYPE}`);
  const unknown = Object.keys(value).filter((key) => !RAR_FIELDS.has(key)).sort();
  if (unknown.length) rarFail(`unknown authorization_details fields: ${unknown.join(", ")}`);
  const has = (key) => Object.hasOwn(value, key);
  const locations = has("locations") ? rarStringList(value.locations, "locations") : [];
  if (!has("actions")) rarFail("authorization_details requires actions");
  const actions = rarStringList(value.actions, "actions");
  const constraints = emptyConstraints();
  if (has("limits")) {
    const limits = value.limits;
    if (!isPlainObject(limits) || Object.keys(limits).length === 0) rarFail("limits must be a non-empty object when present");
    const unknownLimits = Object.keys(limits).filter((key) => !RAR_LIMIT_FIELDS.has(key)).sort();
    if (unknownLimits.length) rarFail(`unknown limits fields: ${unknownLimits.join(", ")}`);
    if (Object.hasOwn(limits, "max_calls")) constraints.max_calls = rarCount(limits.max_calls, "limits.max_calls");
    if (Object.hasOwn(limits, "rate_limit_per_min")) constraints.rate_limit_per_min = rarCount(limits.rate_limit_per_min, "limits.rate_limit_per_min");
    if (Object.hasOwn(limits, "max_amount")) {
      const amount = limits.max_amount;
      if (!isPlainObject(amount) || !exactKeys(amount, ["currency", "amount"])) rarFail("limits.max_amount must have exactly currency and amount");
      if (amount.currency !== AMOUNT_CURRENCY) rarFail(`limits.max_amount.currency must be ${AMOUNT_CURRENCY}`);
      constraints.max_amount_usd = parseAmount(amount.amount);
    }
  }
  if (has("params")) {
    if (!isPlainObject(value.params) || Object.keys(value.params).length === 0 || !isJsonValue(value.params)) {
      rarFail("params must be a non-empty object of JSON values when present");
    }
    constraints.allowed_params = { ...value.params };
  }
  const grant = { actions, locations, constraints, approvalRequired: false, exclusions: [] };
  if (has("delegation")) {
    if (!isPlainObject(value.delegation) || !exactKeys(value.delegation, ["may_delegate_to"])) rarFail("delegation must have exactly may_delegate_to");
    grant.delegate = rarText(value.delegation.may_delegate_to, "delegation.may_delegate_to");
  }
  if (has("parent")) {
    const parent = value.parent;
    if (!isPlainObject(parent) || !exactKeys(parent, ["iss", "jti", "token_hash"])) rarFail("parent must have exactly iss, jti and token_hash");
    if (typeof parent.token_hash !== "string" || !HEX_SHA256.test(parent.token_hash)) rarFail("parent.token_hash must be 64 lowercase hex characters");
    grant.parent = { iss: rarText(parent.iss, "parent.iss"), jti: rarText(parent.jti, "parent.jti"), tokenHash: parent.token_hash };
  }
  if (grant.delegate !== undefined && grant.parent) rarFail("a delegated child cannot itself carry delegation");
  if (has("approval")) {
    const approval = value.approval;
    if (!isPlainObject(approval) || !Object.hasOwn(approval, "required") || Object.keys(approval).some((key) => key !== "required" && key !== "call_hash")) {
      rarFail("approval must have required and optionally call_hash");
    }
    if (approval.required !== true) rarFail("approval.required must be true when approval is present");
    grant.approvalRequired = true;
    if (Object.hasOwn(approval, "call_hash")) {
      if (typeof approval.call_hash !== "string" || !HEX_SHA256.test(approval.call_hash)) rarFail("approval.call_hash must be 64 lowercase hex characters");
      grant.approvalCallHash = approval.call_hash;
    }
  }
  if (has("purpose")) grant.purpose = rarText(value.purpose, "purpose");
  if (has("accountable_owner")) grant.accountableOwner = rarText(value.accountable_owner, "accountable_owner");
  if (has("exclusions")) grant.exclusions = rarStringList(value.exclusions, "exclusions");
  return grant;
}

/** Reject grants that cannot be a standing ceiling. */
export function validateCeiling(ceiling) {
  if (!isPlainObject(ceiling) || !Array.isArray(ceiling.actions) || !isPlainObject(ceiling.constraints)) {
    throw new TypeError("ceiling must be a grant from fromAuthorizationDetails");
  }
  if (ceiling.parent || ceiling.approvalCallHash !== undefined) rarFail("a ceiling cannot carry parent or approval.call_hash");
  return ceiling;
}

/** Throw POLICY_VIOLATION unless the token fits inside `ceiling` (SPEC.md
 * section 14.6: the section 12 attenuation rules against the issuer's
 * registered ceiling). */
export function assertWithinCeiling(claims, ceiling) {
  const iss = claims.iss;
  if (ceiling.locations.length && !capabilityCovered(claims.sub, ceiling.locations)) {
    fail("POLICY_VIOLATION", `Audience '${claims.sub}' is outside the ceiling registered for '${iss}'`);
  }
  for (const capability of claims.capabilities) {
    if (!capabilityCovered(capability, ceiling.actions)) {
      fail("POLICY_VIOLATION", `Capability '${capability}' is outside the ceiling registered for '${iss}'`);
    }
    if (ceiling.exclusions.some((excluded) => capabilityCovered(capability, [excluded]) || capabilityCovered(excluded, [capability]))) {
      fail("POLICY_VIOLATION", `Capability '${capability}' is excluded by the ceiling registered for '${iss}'`);
    }
  }
  const token = claims.constraints ?? {};
  const limits = ceiling.constraints;
  for (const name of ["max_calls", "max_amount_usd", "rate_limit_per_min"]) {
    if (limitIsWider(token[name], limits[name])) fail("POLICY_VIOLATION", `${name} is outside the ceiling registered for '${iss}'`);
  }
  const pins = token.allowed_params ?? {};
  for (const [key, expected] of Object.entries(limits.allowed_params ?? {})) {
    if (!Object.hasOwn(pins, key) || !jsonValuesEqual(pins[key], expected)) {
      fail("POLICY_VIOLATION", `Token does not pin '${key}' as the ceiling registered for '${iss}' requires`);
    }
  }
  if (claims.dlg !== undefined && claims.dlg !== ceiling.delegate) {
    fail("POLICY_VIOLATION", `Delegation to '${claims.dlg}' is outside the ceiling registered for '${iss}'`);
  }
}
