/**
 * Issuer policy -- TypeScript counterpart to swarmauth/policy.py and
 * `TokenIssuer` in swarmauth/middleware.py.
 *
 * A private key that will sign any capability is not an authorization
 * boundary. `IssuerPolicy` is the boundary: it lives next to the signing key
 * and `TokenIssuer` consults it before signing anything.
 */
import { isJsonValue, jsonValuesEqual, type JsonValue } from "./canonicalJson.js";
import type { KeyPair } from "./crypto.js";
import { PolicyViolationError } from "./errors.js";
import type { DelegationRevocationStore, RevocationStore } from "./revocation.js";
import { MAX_TTL_SECONDS, attenuate, capabilityCovered, issue, limitIsWider, parse, type Constraints } from "./token.js";

export interface GrantOptions {
  iss: string;
  sub: string;
  capabilities: string[];
  maxTtlSeconds?: number;
  maxCalls?: number;
  maxAmountUsd?: number;
  rateLimitPerMin?: number;
  /** Agent ids a token under this grant may name in `dlg`. */
  delegates?: string[];
  /** Parameters every token under this grant must pin to these values. */
  pinnedParams?: Record<string, JsonValue>;
}

/** One allowed issuance: who may sign, for which audience, up to which ceiling. */
export class Grant {
  readonly iss: string;
  readonly sub: string;
  readonly capabilities: readonly string[];
  readonly maxTtlSeconds: number;
  readonly maxCalls: number | null;
  readonly maxAmountUsd: number | null;
  readonly rateLimitPerMin: number | null;
  readonly delegates: readonly string[];
  readonly pinnedParams: Readonly<Record<string, JsonValue>>;

  constructor(fields: GrantOptions) {
    if (typeof fields.iss !== "string" || !fields.iss || typeof fields.sub !== "string" || !fields.sub) {
      throw new TypeError("Grant requires iss and sub");
    }
    if (!Array.isArray(fields.capabilities) || fields.capabilities.length === 0 || !fields.capabilities.every((c) => typeof c === "string" && c)) {
      throw new TypeError("Grant requires at least one non-empty capability");
    }
    const maxTtlSeconds = fields.maxTtlSeconds ?? MAX_TTL_SECONDS;
    if (!Number.isInteger(maxTtlSeconds) || maxTtlSeconds <= 0 || maxTtlSeconds > MAX_TTL_SECONDS) {
      throw new RangeError(`maxTtlSeconds must be an integer from 1 to ${MAX_TTL_SECONDS}`);
    }
    for (const name of ["maxCalls", "rateLimitPerMin"] as const) {
      const value = fields[name];
      if (value != null && (!Number.isSafeInteger(value) || value < 1)) throw new RangeError(`${name} must be an integer >= 1 when set`);
    }
    if (fields.maxAmountUsd != null && (typeof fields.maxAmountUsd !== "number" || !Number.isFinite(fields.maxAmountUsd) || fields.maxAmountUsd < 0)) {
      throw new RangeError("maxAmountUsd must be a finite number >= 0 when set");
    }
    const delegates = [...(fields.delegates ?? [])];
    if (!delegates.every((d) => typeof d === "string" && d)) throw new TypeError("delegates must be non-empty strings");
    const pinned = fields.pinnedParams ?? {};
    if (typeof pinned !== "object" || pinned === null || Array.isArray(pinned) || !isJsonValue(pinned)) {
      throw new TypeError("pinnedParams must be a plain object of JSON values");
    }
    this.iss = fields.iss;
    this.sub = fields.sub;
    this.capabilities = Object.freeze([...fields.capabilities]);
    this.maxTtlSeconds = maxTtlSeconds;
    this.maxCalls = fields.maxCalls ?? null;
    this.maxAmountUsd = fields.maxAmountUsd ?? null;
    this.rateLimitPerMin = fields.rateLimitPerMin ?? null;
    this.delegates = Object.freeze(delegates);
    this.pinnedParams = Object.freeze({ ...pinned });
  }
}

export interface IssuanceRequest {
  iss: string;
  sub: string;
  capabilities: readonly string[];
  constraints?: Constraints;
  ttlSeconds?: number;
  dlg?: string;
}

/** Set of grants a token issuer is allowed to sign. */
export class IssuerPolicy {
  private readonly grants: Grant[];

  constructor(grants: Grant[] = []) {
    this.grants = [...grants];
  }

  allow(grant: Grant): void {
    this.grants.push(grant);
  }

  /** Throw PolicyViolationError unless one grant covers this issuance. */
  check(request: IssuanceRequest): void {
    const candidates = this.grants.filter((grant) => grant.iss === request.iss && grant.sub === request.sub);
    if (!candidates.length) throw new PolicyViolationError(`No grant allows '${request.iss}' to issue tokens for '${request.sub}'`);
    const reasons: string[] = [];
    for (const grant of candidates) {
      const reason = grantDenies(grant, request);
      if (reason === null) return;
      reasons.push(reason);
    }
    throw new PolicyViolationError(reasons.join("; "));
  }
}

function grantDenies(grant: Grant, request: IssuanceRequest): string | null {
  for (const capability of request.capabilities) {
    if (!capabilityCovered(capability, grant.capabilities)) {
      return `Capability '${capability}' exceeds the grant for '${grant.iss}' -> '${grant.sub}'`;
    }
  }
  const ttlSeconds = request.ttlSeconds ?? 10;
  if (ttlSeconds > grant.maxTtlSeconds) return `ttlSeconds ${ttlSeconds} exceeds grant ceiling ${grant.maxTtlSeconds}`;
  const c = request.constraints ?? {};
  if (limitIsWider(c.maxCalls ?? null, grant.maxCalls)) return "maxCalls exceeds the grant ceiling";
  if (limitIsWider(c.maxAmountUsd ?? null, grant.maxAmountUsd)) return "maxAmountUsd exceeds the grant ceiling";
  if (limitIsWider(c.rateLimitPerMin ?? null, grant.rateLimitPerMin)) return "rateLimitPerMin exceeds the grant ceiling";
  const pins = c.allowedParams ?? {};
  for (const [key, expected] of Object.entries(grant.pinnedParams)) {
    if (!Object.prototype.hasOwnProperty.call(pins, key) || !jsonValuesEqual(pins[key], expected)) {
      return `Issued token does not pin '${key}' to ${JSON.stringify(expected)}`;
    }
  }
  if (request.dlg !== undefined && !grant.delegates.includes(request.dlg)) return `Grant does not allow delegation to '${request.dlg}'`;
  return null;
}

/** Signs tokens with one key pair, refusing anything outside `policy` when
 * one is given. Pass a policy in every process that holds a private key;
 * without one, this signs whatever it is asked to sign. */
/** Copy the declared constraint fields by name, so a getter on a class
 * instance is read once and kept, and a nested pin can't be changed later.
 * Unknown own keys are carried over so `normalizeConstraints` still refuses
 * them rather than having them silently dropped. */
function snapshotConstraints(constraints: Constraints): Constraints {
  // A null-prototype target keeps an own `__proto__` key as a plain key, so
  // `normalizeConstraints` still sees it and refuses it.
  const copy: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
  for (const name of Object.keys(constraints)) copy[name] = (constraints as Record<string, unknown>)[name];
  const { maxCalls, maxAmountUsd, rateLimitPerMin, allowedParams } = constraints;
  if (maxCalls !== undefined) copy.maxCalls = maxCalls;
  if (maxAmountUsd !== undefined) copy.maxAmountUsd = maxAmountUsd;
  if (rateLimitPerMin !== undefined) copy.rateLimitPerMin = rateLimitPerMin;
  if (allowedParams !== undefined) copy.allowedParams = structuredClone(allowedParams);
  return copy as Constraints;
}

export class TokenIssuer {
  constructor(
    readonly keyPair: KeyPair,
    readonly policy?: IssuerPolicy,
  ) {}

  async issue(request: IssuanceRequest): Promise<string> {
    const snapshot: IssuanceRequest = {
      iss: request.iss,
      sub: request.sub,
      capabilities: [...request.capabilities],
      ...(request.constraints === undefined ? {} : { constraints: snapshotConstraints(request.constraints) }),
      ...(request.ttlSeconds === undefined ? {} : { ttlSeconds: request.ttlSeconds }),
      ...(request.dlg === undefined ? {} : { dlg: request.dlg }),
    };
    this.policy?.check(snapshot);
    return issue({ issuerKeyPair: this.keyPair, ...snapshot, capabilities: [...snapshot.capabilities] });
  }

  /** Mint one narrower child of `parent` with this issuer's key. */
  async attenuate(
    parent: string,
    request: { iss: string; capabilities: string[]; constraints?: Constraints; ttlSeconds?: number; revocationStore?: RevocationStore | DelegationRevocationStore },
  ): Promise<string> {
    const parentClaims = parse(parent).claims;
    // Snapshot the declared fields first: the policy checks, and attenuate
    // signs, these copies, so a caller mutating its own request object while
    // attenuate awaits cannot get values signed that the policy never saw. A
    // stray `parent` or `issuerKeyPair` on `request` is never forwarded.
    const capabilities = [...request.capabilities];
    const constraints = request.constraints === undefined ? undefined : snapshotConstraints(request.constraints);
    const ttlSeconds = request.ttlSeconds;
    this.policy?.check({
      iss: request.iss,
      sub: parentClaims.sub,
      capabilities,
      ...(constraints === undefined ? {} : { constraints }),
      ...(ttlSeconds === undefined ? {} : { ttlSeconds }),
    });
    return attenuate({
      issuerKeyPair: this.keyPair,
      parent,
      iss: request.iss,
      capabilities,
      ...(constraints === undefined ? {} : { constraints }),
      ...(ttlSeconds === undefined ? {} : { ttlSeconds }),
      ...(request.revocationStore === undefined ? {} : { revocationStore: request.revocationStore }),
    });
  }
}
