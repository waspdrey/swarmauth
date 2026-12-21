/**
 * Capability token creation, parsing, and verification -- TypeScript
 * counterpart to swarmauth/token.py. See SPEC.md for the full protocol
 * specification; this module implements it, it does not redefine it.
 */
import { b64urlDecode, b64urlEncode } from "./base64.js";
import { PyFloat, canonicalJsonBytes, isJsonValue, jsonValuesEqual, type JsonValue } from "./canonicalJson.js";
import { KeyPair, verifySignature } from "./crypto.js";
import {
  AudienceMismatchError,
  CapabilityViolationError,
  ConstraintViolationError,
  DelegationError,
  InvalidSignatureError,
  MalformedTokenError,
  TokenExpiredError,
  TokenNotYetValidError,
  TokenRevokedError,
  UnknownIssuerError,
} from "./errors.js";
import type { DelegationRevocationStore, RevocationStore } from "./revocation.js";
import { assertWithinCeiling, validateCeiling, type RarGrant } from "./rar.js";

export const TOKEN_TYPE = "JCT";
export const ALG = "EdDSA";
export const MAX_TTL_SECONDS = 30;
/** Largest clock-skew allowance a verifier may use, matching the Go SDK. */
export const MAX_LEEWAY_SECONDS = 2;

export interface Constraints {
  maxCalls?: number;
  maxAmountUsd?: number;
  rateLimitPerMin?: number;
  allowedParams?: Record<string, JsonValue>;
}

/** Constraints as carried on a parsed/issued token: unset fields are
 * explicitly `null` (matching the wire format), not simply absent. */
export interface NormalizedConstraints {
  maxCalls: number | null;
  maxAmountUsd: number | null;
  rateLimitPerMin: number | null;
  allowedParams: Record<string, JsonValue>;
}

export interface CapabilityClaims {
  iss: string;
  sub: string;
  capabilities: string[];
  constraints: NormalizedConstraints;
  iat: number;
  exp: number;
  jti: string;
  dlg?: string;
  prf?: string;
}

interface Header {
  alg: string;
  typ: string;
  kid: string;
}

function generateJti(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return b64urlEncode(bytes);
}

function requireLimit(name: string, value: unknown, kind: "count" | "amount"): void {
  if (kind === "amount") {
    if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
      throw new RangeError(`${name} must be a finite, non-negative number`);
    }
  } else if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 1) {
    throw new RangeError(`${name} must be an integer >= 1`);
  }
}

function requireAllowedParams(value: unknown): Record<string, JsonValue> {
  if (value === null || typeof value !== "object" || Array.isArray(value) || !isJsonValue(value)) {
    throw new TypeError("allowedParams must be a plain object of JSON values (finite numbers, no undefined)");
  }
  return value as Record<string, JsonValue>;
}

const CONSTRAINT_OPTION_NAMES = new Set(["maxCalls", "maxAmountUsd", "rateLimitPerMin", "allowedParams"]);

/** Validate caller-supplied constraints the way the reference SDK's Pydantic
 * model does: counts are integers >= 1, the amount is a finite number >= 0,
 * pins are plain JSON, and unknown fields are refused rather than ignored. */
function normalizeConstraints(c?: Constraints): NormalizedConstraints {
  for (const name of Object.keys(c ?? {})) {
    if (!CONSTRAINT_OPTION_NAMES.has(name)) throw new TypeError(`Unknown constraint '${name}'`);
  }
  if (c?.maxCalls != null) requireLimit("maxCalls", c.maxCalls, "count");
  if (c?.maxAmountUsd != null) requireLimit("maxAmountUsd", c.maxAmountUsd, "amount");
  if (c?.rateLimitPerMin != null) requireLimit("rateLimitPerMin", c.rateLimitPerMin, "count");
  return {
    maxCalls: c?.maxCalls ?? null,
    maxAmountUsd: c?.maxAmountUsd ?? null,
    rateLimitPerMin: c?.rateLimitPerMin ?? null,
    allowedParams: c?.allowedParams == null ? {} : { ...requireAllowedParams(c.allowedParams) },
  };
}

// The wire format's field names and null-vs-absent handling must match
// swarmauth/token.py's Pydantic model_dump(mode="json") byte-for-byte
// (SPEC.md §3.3/§3.4): snake_case keys, nulls (not omission) for unset
// optional constraint fields.
function claimsToWireJson(claims: CapabilityClaims): Parameters<typeof canonicalJsonBytes>[0] {
  const amount = claims.constraints.maxAmountUsd;
  const wire: Record<string, Parameters<typeof canonicalJsonBytes>[0]> = {
    iss: claims.iss,
    sub: claims.sub,
    capabilities: claims.capabilities,
    constraints: {
      max_calls: claims.constraints.maxCalls,
      // Python types this as float, so 5 is signed as 5.0 (SPEC.md §3.4).
      max_amount_usd: amount === null ? null : new PyFloat(amount),
      rate_limit_per_min: claims.constraints.rateLimitPerMin,
      allowed_params: claims.constraints.allowedParams,
    },
    iat: claims.iat,
    exp: claims.exp,
    jti: claims.jti,
  };
  if (claims.dlg !== undefined) wire.dlg = claims.dlg;
  if (claims.prf !== undefined) wire.prf = claims.prf;
  return wire;
}

const CLAIM_NAMES = new Set(["iss", "sub", "capabilities", "constraints", "iat", "exp", "jti", "dlg", "prf"]);
const CONSTRAINT_NAMES = new Set(["max_calls", "max_amount_usd", "rate_limit_per_min", "allowed_params"]);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Validate a decoded payload against the claims schema (SPEC.md §3.2, §4
 * step 4): missing, extra, and mistyped fields are all rejected, so this SDK
 * accepts exactly the tokens the reference SDK accepts. */
function wireJsonToClaims(payload: unknown): CapabilityClaims {
  if (!isPlainObject(payload)) {
    throw new MalformedTokenError("Token payload is not a JSON object");
  }
  const p = payload;
  for (const key of Object.keys(p)) {
    if (!CLAIM_NAMES.has(key)) throw new MalformedTokenError(`Token payload has unknown claim '${key}'`);
  }
  const required = ["iss", "sub", "capabilities", "iat", "exp", "jti"] as const;
  for (const key of required) {
    if (!(key in p)) throw new MalformedTokenError(`Token payload missing required claim '${key}'`);
  }
  if (typeof p.iss !== "string" || typeof p.sub !== "string" || typeof p.jti !== "string") {
    throw new MalformedTokenError("Token payload has a wrongly-typed string claim");
  }
  if (p.iss === "" || p.sub === "") throw new MalformedTokenError("'iss' and 'sub' must be non-empty strings");
  if (!Array.isArray(p.capabilities) || p.capabilities.length === 0 || !p.capabilities.every((c) => typeof c === "string" && c.length > 0)) {
    throw new MalformedTokenError("'capabilities' must be a non-empty array of non-empty strings");
  }
  if (!Number.isSafeInteger(p.iat) || !Number.isSafeInteger(p.exp)) {
    throw new MalformedTokenError("'iat'/'exp' must be integers");
  }
  for (const key of ["dlg", "prf"] as const) {
    if (p[key] !== undefined && (typeof p[key] !== "string" || p[key].length === 0)) {
      throw new MalformedTokenError(`'${key}' must be a non-empty string when present`);
    }
  }
  const c = p.constraints ?? {};
  if (!isPlainObject(c)) throw new MalformedTokenError("'constraints' must be a JSON object");
  for (const key of Object.keys(c)) {
    if (!CONSTRAINT_NAMES.has(key)) throw new MalformedTokenError(`Token constraints have unknown field '${key}'`);
  }
  const allowedParams = c.allowed_params ?? {};
  if (!isPlainObject(allowedParams)) throw new MalformedTokenError("'allowed_params' must be a JSON object");
  const constraints: NormalizedConstraints = {
    maxCalls: (c.max_calls ?? null) as number | null,
    maxAmountUsd: (c.max_amount_usd ?? null) as number | null,
    rateLimitPerMin: (c.rate_limit_per_min ?? null) as number | null,
    allowedParams: allowedParams as Record<string, JsonValue>,
  };
  try {
    if (constraints.maxCalls !== null) requireLimit("max_calls", constraints.maxCalls, "count");
    if (constraints.maxAmountUsd !== null) requireLimit("max_amount_usd", constraints.maxAmountUsd, "amount");
    if (constraints.rateLimitPerMin !== null) requireLimit("rate_limit_per_min", constraints.rateLimitPerMin, "count");
  } catch (error) {
    throw new MalformedTokenError(`Invalid constraints: ${(error as Error).message}`);
  }
  return {
    iss: p.iss,
    sub: p.sub,
    capabilities: p.capabilities as string[],
    constraints,
    iat: p.iat as number,
    exp: p.exp as number,
    jti: p.jti,
    ...(p.dlg === undefined ? {} : { dlg: p.dlg as string }),
    ...(p.prf === undefined ? {} : { prf: p.prf as string }),
  };
}

function requireTtl(ttlSeconds: number): void {
  if (!Number.isInteger(ttlSeconds) || ttlSeconds <= 0 || ttlSeconds > MAX_TTL_SECONDS) {
    throw new RangeError(`ttlSeconds must be an integer from 1 to ${MAX_TTL_SECONDS}`);
  }
}

function requireNonEmptyString(name: string, value: unknown): void {
  if (typeof value !== "string" || value.length === 0) throw new TypeError(`${name} must be a non-empty string`);
}

function requireCapabilities(capabilities: unknown): void {
  if (!Array.isArray(capabilities) || capabilities.length === 0 || !capabilities.every((c) => typeof c === "string" && c.length > 0)) {
    throw new TypeError("capabilities must be a non-empty array of non-empty strings");
  }
}

function nowSeconds(): number {
  return Math.floor(Date.now() / 1000);
}

export interface IssueOptions {
  issuerKeyPair: KeyPair;
  iss: string;
  sub: string;
  capabilities: string[];
  constraints?: Constraints;
  ttlSeconds?: number;
  /** Agent id allowed to mint one narrower child with `attenuate` (SPEC.md
   * §12). A token with `dlg` is not itself an execution credential. */
  dlg?: string;
}

/**
 * Create and sign a new capability token. `ttlSeconds` must be an integer from 1 to
 * MAX_TTL_SECONDS; a larger value is rejected, never silently shortened (SPEC §3).
 */
export async function issue(options: IssueOptions): Promise<string> {
  const ttlSeconds = options.ttlSeconds ?? 10;
  requireTtl(ttlSeconds);
  requireNonEmptyString("iss", options.iss);
  requireNonEmptyString("sub", options.sub);
  requireCapabilities(options.capabilities);
  if (options.dlg !== undefined) requireNonEmptyString("dlg", options.dlg);

  const now = nowSeconds();
  const claims: CapabilityClaims = {
    iss: options.iss,
    sub: options.sub,
    capabilities: [...options.capabilities],
    constraints: normalizeConstraints(options.constraints),
    iat: now,
    exp: now + ttlSeconds,
    jti: generateJti(),
    ...(options.dlg === undefined ? {} : { dlg: options.dlg }),
  };
  return buildToken(options.issuerKeyPair, claims);
}

/** Internal: builds and signs a token from already-constructed claims.
 * Exported for use by conformance tooling that needs to pin iat/exp/jti
 * (real callers should use `issue`, which derives them safely). */
export async function buildToken(keyPair: KeyPair, claims: CapabilityClaims): Promise<string> {
  const header: Header = { alg: ALG, typ: TOKEN_TYPE, kid: keyPair.publicKeyId };
  const headerB64 = b64urlEncode(canonicalJsonBytes(header as unknown as JsonValue));
  const payloadB64 = b64urlEncode(canonicalJsonBytes(claimsToWireJson(claims)));
  const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
  const signature = await keyPair.sign(signingInput);
  return `${headerB64}.${payloadB64}.${b64urlEncode(signature)}`;
}

export interface ParsedToken {
  header: Header;
  claims: CapabilityClaims;
  signingInput: Uint8Array;
}

/** Decode a token WITHOUT verifying its signature. */
export function parse(token: string): ParsedToken {
  const parts = token.split(".");
  if (parts.length !== 3) {
    throw new MalformedTokenError(`Expected 3 dot-separated parts, got ${parts.length}`);
  }
  const [headerB64, payloadB64] = parts as [string, string, string];

  let header: Header;
  let payload: unknown;
  try {
    header = JSON.parse(new TextDecoder().decode(b64urlDecode(headerB64)));
    payload = JSON.parse(new TextDecoder().decode(b64urlDecode(payloadB64)));
  } catch {
    throw new MalformedTokenError("Token header/payload is not valid base64url JSON");
  }

  if (!isPlainObject(header)) {
    throw new MalformedTokenError("Token header is not a JSON object");
  }
  if (header.typ !== TOKEN_TYPE || header.alg !== ALG) {
    throw new MalformedTokenError(`Unsupported token header: ${JSON.stringify(header)}`);
  }
  try {
    b64urlDecode(parts[2] as string);
  } catch {
    throw new MalformedTokenError("Token signature is not valid base64url");
  }

  const claims = wireJsonToClaims(payload);
  const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
  return { header, claims, signingInput };
}

export interface VerifyOptions {
  issuerPublicKey?: Uint8Array;
  registry?: KeyRegistry;
  audience?: string;
  /** Clock-skew allowance in seconds, an integer from 0 to MAX_LEEWAY_SECONDS
   * (default 2, SPEC.md §4 step 8). Revocation stores and usage trackers keep
   * their records for this long past `exp`, so it cannot be larger. */
  leewaySeconds?: number;
  /** When supplied, a token (or, for a delegated token, its parent) whose
   * `jti` is revoked is rejected with TokenRevokedError (SPEC.md §4 step 9). */
  revocationStore?: RevocationStore;
}

/** Map of issuer id -> trusted raw Ed25519 public key(s), mirroring
 * swarmauth/registry.py: several keys per issuer during rotation (newest
 * first), separate holder keys for delegates (SPEC.md §8, §12), and
 * immediate key revocation. */
export class KeyRegistry {
  private readonly roots = new Map<string, Uint8Array[]>();
  private readonly holders = new Map<string, Uint8Array[]>();
  private readonly ceilings = new Map<string, RarGrant>();

  /** Trust `publicKey` for `iss`. By default it becomes the only trusted
   * key. With `{ rotate: true }` it is added ahead of the existing keys, so
   * tokens signed by the old key keep verifying until it is revoked.
   * `ceiling`, when given, is also set as the issuer's ceiling; omitting it
   * keeps any ceiling already set. */
  register(iss: string, publicKey: Uint8Array, options: { rotate?: boolean; ceiling?: RarGrant } = {}): void {
    const key = copyKey(publicKey);
    if (options.ceiling) this.ceilings.set(iss, validateCeiling(options.ceiling));
    const existing = this.roots.get(iss);
    if (options.rotate && existing?.length) {
      this.roots.set(iss, [key, ...existing.filter((item) => !sameKey(item, key))]);
    } else {
      this.roots.set(iss, [key]);
    }
  }

  /** Trust `publicKey` to sign one attenuated child for `iss`. Holder keys
   * are never roots of trust: a token with no `prf` is never accepted under
   * one. */
  registerHolder(iss: string, publicKey: Uint8Array, options: { ceiling?: RarGrant } = {}): void {
    const key = copyKey(publicKey);
    if (options.ceiling) this.ceilings.set(iss, validateCeiling(options.ceiling));
    const existing = (this.holders.get(iss) ?? []).filter((item) => !sameKey(item, key));
    this.holders.set(iss, [key, ...existing]);
  }

  /** Stop trusting one root key for `iss` immediately. */
  revoke(iss: string, publicKey: Uint8Array): void {
    removeKey(this.roots, iss, publicKey);
  }

  /** Stop trusting one holder key for `iss` immediately. */
  revokeHolder(iss: string, publicKey: Uint8Array): void {
    removeKey(this.holders, iss, publicKey);
  }

  /** Stop trusting every root and holder key for `iss`, and drop its ceiling. */
  revokeIssuer(iss: string): void {
    this.roots.delete(iss);
    this.holders.delete(iss);
    this.ceilings.delete(iss);
  }

  /** Register the most `iss` may ever authorize (SPEC.md §14.6): a parsed
   * SwarmAuth authorization_details object. With one set, `verify` rejects
   * any token for `iss` (root or holder) that does not fit inside it, with
   * PolicyViolationError. `null` removes it. */
  setCeiling(iss: string, ceiling: RarGrant | null): void {
    if (ceiling === null) this.ceilings.delete(iss);
    else this.ceilings.set(iss, validateCeiling(ceiling));
  }

  ceilingFor(iss: string): RarGrant | undefined {
    return this.ceilings.get(iss);
  }

  isKnown(iss: string): boolean {
    return (this.roots.get(iss)?.length ?? 0) > 0;
  }

  /** Trusted keys for `iss`, newest first. Throws UnknownIssuerError when
   * none is registered: a registration gap, not a forgery. */
  keysFor(iss: string, holder = false): Uint8Array[] {
    const keys = (holder ? this.holders : this.roots).get(iss);
    if (!keys?.length) {
      throw new UnknownIssuerError(holder ? `No holder key registered for delegate '${iss}'` : `No trusted key registered for issuer '${iss}'`);
    }
    return keys.map(copyKey);
  }

  holderKeysFor(iss: string): Uint8Array[] {
    return this.keysFor(iss, true);
  }
}

function copyKey(key: Uint8Array): Uint8Array {
  if (!(key instanceof Uint8Array) || key.length !== 32) throw new RangeError("Ed25519 public keys must be 32 bytes");
  return new Uint8Array(key);
}

function removeKey(map: Map<string, Uint8Array[]>, iss: string, publicKey: Uint8Array): void {
  const remaining = (map.get(iss) ?? []).filter((item) => !sameKey(item, publicKey));
  if (remaining.length) map.set(iss, remaining);
  else map.delete(iss);
}

function sameKey(left: Uint8Array, right: Uint8Array): boolean {
  return left.length === right.length && left.every((value, index) => value === right[index]);
}

function kidBytes(header: Header): Uint8Array {
  if (typeof header.kid !== "string" || header.kid.length === 0) {
    throw new MalformedTokenError("Token header is missing kid");
  }
  let raw: Uint8Array;
  try {
    raw = b64urlDecode(header.kid);
  } catch {
    throw new MalformedTokenError("Token kid is not valid base64url");
  }
  if (raw.length !== 32) throw new MalformedTokenError("Token kid is not a 32-byte Ed25519 public key");
  return raw;
}

async function verifySignatureAndKid(
  header: Header,
  claims: CapabilityClaims,
  signingInput: Uint8Array,
  signature: Uint8Array,
  options: VerifyOptions,
  holder: boolean,
): Promise<void> {
  const kid = kidBytes(header);
  if (options.registry) {
    const trusted = options.registry.keysFor(claims.iss, holder);
    if (!trusted.some((key) => sameKey(key, kid))) {
      throw new InvalidSignatureError(`Token kid is not a trusted key for issuer '${claims.iss}'`);
    }
    if (!(await verifySignature(kid, signingInput, signature))) {
      throw new InvalidSignatureError("Ed25519 signature verification failed");
    }
    return;
  }
  if (holder) throw new DelegationError("Delegated tokens require a key registry containing the root issuer and delegate");
  if (!options.issuerPublicKey) throw new TypeError("Pass exactly one of issuerPublicKey or registry");
  if (!sameKey(options.issuerPublicKey, kid)) {
    throw new InvalidSignatureError("Token kid does not match the trusted issuer public key");
  }
  if (!(await verifySignature(options.issuerPublicKey, signingInput, signature))) {
    throw new InvalidSignatureError("Ed25519 signature verification failed");
  }
}

/** True when `capability` is equal to or narrower than some entry in `granted`. */
export function capabilityCovered(capability: string, granted: readonly string[]): boolean {
  return granted.some((item) => item === capability || (item.endsWith(":*") && capability.startsWith(item.slice(0, -1))));
}

/** True when `child` allows more than `parent` (null means unlimited). */
export function limitIsWider(child: number | null | undefined, parent: number | null | undefined): boolean {
  if (parent == null) return false;
  if (child == null || !Number.isFinite(child)) return true;
  return child > parent;
}

function assertAttenuated(parent: CapabilityClaims, child: CapabilityClaims): void {
  if (parent.prf) throw new DelegationError("Only one delegation hop is allowed");
  if (!parent.dlg || parent.dlg !== child.iss) {
    throw new DelegationError(`Parent token does not authorize '${child.iss}' to attenuate it`);
  }
  if (child.dlg) throw new DelegationError("An attenuated token cannot itself be delegated further");
  if (child.sub !== parent.sub) {
    throw new DelegationError(`Attenuated token retargets audience from '${parent.sub}' to '${child.sub}'`);
  }
  if (child.iat < parent.iat || child.exp > parent.exp) {
    throw new DelegationError("Attenuated token lifetime is outside the parent token's lifetime");
  }
  for (const capability of child.capabilities) {
    if (!capabilityCovered(capability, parent.capabilities)) {
      throw new DelegationError(`Attenuated capability '${capability}' exceeds the parent grant`);
    }
  }
  for (const name of ["maxCalls", "maxAmountUsd", "rateLimitPerMin"] as const) {
    if (limitIsWider(child.constraints[name], parent.constraints[name])) {
      throw new DelegationError(`Attenuated ${name} widens the parent limit`);
    }
  }
  const childPins = child.constraints.allowedParams;
  for (const [key, expected] of Object.entries(parent.constraints.allowedParams)) {
    if (!Object.prototype.hasOwnProperty.call(childPins, key) || !jsonValuesEqual(childPins[key], expected)) {
      throw new DelegationError(`Attenuated token drops or changes pinned parameter '${key}'`);
    }
  }
}

async function assertNotRevoked(claims: CapabilityClaims, options: VerifyOptions): Promise<void> {
  if (options.revocationStore && (await isRevokedBy(options.revocationStore, claims.iss, claims.jti))) {
    throw new TokenRevokedError(`Token '${claims.jti}' has been revoked`);
  }
}

/** @internal Resolve and bound `leewaySeconds` the way `verify` does. */
export function resolveLeeway(options: VerifyOptions): number {
  const leeway = options.leewaySeconds ?? 2;
  if (!Number.isInteger(leeway) || leeway < 0 || leeway > MAX_LEEWAY_SECONDS) {
    throw new RangeError(`leewaySeconds must be an integer from 0 to ${MAX_LEEWAY_SECONDS}`);
  }
  return leeway;
}

/** @internal TTL ceiling and current-time window for one token. */
export function checkLifetime(claims: CapabilityClaims, leewaySeconds: number, label = "Token"): void {
  if (claims.exp - claims.iat > MAX_TTL_SECONDS) {
    throw new TokenExpiredError(`${label} TTL ${claims.exp - claims.iat}s exceeds max ${MAX_TTL_SECONDS}s`);
  }
  const now = nowSeconds();
  if (now < claims.iat - leewaySeconds) {
    throw new TokenNotYetValidError(`${label} not valid until ${claims.iat}, now is ${now}`);
  }
  if (now > claims.exp + leewaySeconds) {
    throw new TokenExpiredError(`${label} expired at ${claims.exp}, now is ${now}`);
  }
}

/** SPEC.md §4 steps 1-9 for one token: parse, kid + signature, TTL ceiling,
 * lifetime, revocation. */
async function verifyCore(token: string, options: VerifyOptions, holder: boolean, leewaySeconds: number, label: string): Promise<CapabilityClaims> {
  const { header, claims, signingInput } = parse(token);
  const signature = b64urlDecode(token.split(".")[2] as string);
  await verifySignatureAndKid(header, claims, signingInput, signature, options, holder);
  checkLifetime(claims, leewaySeconds, label);
  await assertNotRevoked(claims, options);
  const ceiling = options.registry?.ceilingFor(claims.iss);
  if (ceiling) assertWithinCeiling(claims, ceiling);
  return claims;
}

/** Fully verify a token: signature, TTL ceiling, expiry, revocation (when a
 * `revocationStore` is supplied), delegation, and (optionally) audience.
 *
 * Supports either a single trusted issuer key or a KeyRegistry for root and
 * delegated holder keys. For a delegated token the parent goes through the
 * same checks as a root token -- signature, lifetime and revocation -- so
 * revoking a parent `jti` rejects every token attenuated from it.
 */
/** A store written for the old `isRevoked(jti)` API would read the issuer as
 * the jti and silently miss every revocation, so refuse it loudly. */
function isRevokedBy(store: RevocationStore, iss: string, jti: string): boolean | Promise<boolean> {
  if (typeof store.isRevoked === "function" && store.isRevoked.length === 1) {
    throw new TypeError("revocationStore.isRevoked must take (iss, jti); a one-argument isRevoked(jti) store predates issuer-bound revocation");
  }
  return store.isRevoked(iss, jti);
}

export async function verify(token: string, options: VerifyOptions): Promise<CapabilityClaims> {
  if ((options.issuerPublicKey === undefined) === (options.registry === undefined)) {
    throw new TypeError("Pass exactly one of issuerPublicKey or registry");
  }
  const leewaySeconds = resolveLeeway(options);
  const preview = parse(token).claims;
  if (preview.prf && !options.registry) {
    throw new DelegationError("Delegated tokens require a key registry containing the root issuer and delegate");
  }

  const claims = await verifyCore(token, options, Boolean(preview.prf), leewaySeconds, "Token");

  if (options.audience !== undefined && claims.sub !== options.audience) {
    throw new AudienceMismatchError(`Token audience '${claims.sub}' does not match '${options.audience}'`);
  }

  let parent: CapabilityClaims | undefined;
  if (claims.prf) {
    if (parse(claims.prf).claims.prf) throw new DelegationError("Only one delegation hop is allowed");
    parent = await verifyCore(claims.prf, options, false, leewaySeconds, "Parent token");
    assertAttenuated(parent, claims);
  } else if (claims.dlg) {
    throw new DelegationError("A delegable token cannot be presented as an execution credential; attenuate it first");
  }

  // A revocation store may answer asynchronously; re-check the lifetimes
  // against a fresh clock so a slow lookup cannot return an expired token.
  checkLifetime(claims, leewaySeconds, "Token");
  if (parent) checkLifetime(parent, leewaySeconds, "Parent token");
  return claims;
}

export interface AttenuateOptions {
  /** The delegate's own key pair: its public key must be registered as a
   * holder key for `iss` on every verifier. */
  issuerKeyPair: KeyPair;
  /** The delegable parent token (its `dlg` must equal `iss`). */
  parent: string;
  iss: string;
  capabilities: string[];
  constraints?: Constraints;
  ttlSeconds?: number;
  /** When supplied, refuse to attenuate a revoked parent; and when the store
   * can `link`, register the child so revoking the parent's tree revokes it. */
  revocationStore?: RevocationStore | DelegationRevocationStore;
}

/** Mint one narrower child of `parent` (SPEC.md §12). `sub` is copied from
 * the parent, the child cannot redelegate, and this refuses to mint a child
 * that verifiers would reject. The child expires no later than the parent. */
export async function attenuate(options: AttenuateOptions): Promise<string> {
  const ttlSeconds = options.ttlSeconds ?? 10;
  requireTtl(ttlSeconds);
  requireNonEmptyString("iss", options.iss);
  requireCapabilities(options.capabilities);
  const parentClaims = parse(options.parent).claims;
  checkLifetime(parentClaims, 0, "Parent token");
  if (options.revocationStore && (await isRevokedBy(options.revocationStore, parentClaims.iss, parentClaims.jti))) {
    throw new TokenRevokedError(`Parent token '${parentClaims.jti}' has been revoked`);
  }

  const now = nowSeconds();
  const child: CapabilityClaims = {
    iss: options.iss,
    sub: parentClaims.sub,
    capabilities: [...options.capabilities],
    constraints: normalizeConstraints(options.constraints),
    iat: now,
    exp: now + ttlSeconds,
    jti: generateJti(),
    prf: options.parent,
  };
  assertAttenuated(parentClaims, child);
  const token = await buildToken(options.issuerKeyPair, child);
  const store = options.revocationStore as Partial<DelegationRevocationStore> | undefined;
  if (store && typeof store.link === "function") {
    await store.link({
      parentIss: parentClaims.iss,
      parentJti: parentClaims.jti,
      childIss: child.iss,
      childJti: child.jti,
      childExpiresAt: child.exp,
    });
  }
  // Signing and linking may await; refuse to hand back a child that a
  // verifier would already reject.
  checkLifetime(parentClaims, 0, "Parent token");
  checkLifetime(child, 0, "Child token");
  return token;
}

/** Raise CapabilityViolationError unless `required` is granted.
 * Supports exact match or a `prefix:*` wildcard grant (e.g. `tool:*` grants `tool:read_invoice`). */
export function checkCapability(claims: CapabilityClaims, required: string): void {
  if (capabilityCovered(required, claims.capabilities)) return;
  throw new CapabilityViolationError(`Token does not grant capability '${required}'`, required, claims.capabilities);
}

/** Enforce the constraints.allowedParams exact-match allowlist. Every pinned
 * key must be present in `params` with a structurally equal JSON value of
 * the same type (`true` never matches `1`, a missing key never matches
 * `null`). */
export function checkParams(claims: CapabilityClaims, params: Record<string, unknown>): void {
  for (const [key, expected] of Object.entries(claims.constraints.allowedParams)) {
    if (!Object.prototype.hasOwnProperty.call(params, key) || !jsonValuesEqual(params[key], expected)) {
      throw new ConstraintViolationError(
        `Parameter '${key}'=${JSON.stringify(params[key]) ?? "undefined"} does not match required value ${JSON.stringify(expected)}`,
        "allowed_params",
      );
    }
  }
}
