/**
 * Execution-boundary enforcement -- TypeScript counterpart to
 * `verify_and_check` and `UsageTracker` in swarmauth/middleware.py
 * (SPEC.md §4 steps 12-14, §10).
 *
 * `verify` proves a token is genuine and current. `verifyAndCheck` is what a
 * tool runs before it acts: it also checks the required capability, the
 * pinned parameters, and the stateful limits (`maxCalls`, `maxAmountUsd`,
 * `rateLimitPerMin`) against a usage tracker. It fails closed whenever a
 * limit cannot be enforced.
 */
import { ConstraintViolationError, TokenExpiredError } from "./errors.js";
import { tokenKey } from "./revocation.js";
import { checkCapability, checkLifetime, checkParams, parse, resolveLeeway, verify, type CapabilityClaims, type VerifyOptions } from "./token.js";

/** Kept past `exp` for as long as `verify` can accept the token: the
 * maximum 2-second leeway plus the partial second integer checks accept. */
const USAGE_RETENTION_AFTER_EXP_SECONDS = 3;

/** Storage boundary for usage accounting. Methods may return a Promise, so a
 * shared store (Redis, a database) can implement it for many verifiers. */
export interface UsageRecorder {
  checkAndRecord(claims: CapabilityClaims, amount: number): void | Promise<void>;
  /** Reserve one call against every token in `chain` atomically, or none.
   * Required when a delegated token's parent carries stateful limits. */
  checkAndRecordChain?(chain: readonly CapabilityClaims[], amount: number): void | Promise<void>;
}

interface TokenUsage {
  calls: number;
  spent: number;
  timestamps: number[];
  expiresAt: number;
}

/** The key a usage record is filed under: the token's issuer and `jti`.
 * A `jti` is chosen by whoever signs the token, so a delegate could copy
 * another grant's parent `jti` into its own child and spend that parent's
 * allowance. The issuer is authenticated by the signature and a delegate can
 * never sign as the root issuer, so binding the record to both keeps every
 * grant's counters out of other signers' reach. The key is
 * `tokenKey(iss, jti)`, so no two (iss, jti) pairs share a key. */
export function usageKey(claims: CapabilityClaims): string {
  return tokenKey(claims.iss, claims.jti);
}

/** Process-local usage tracker keyed by issuer and `jti` (see `usageKey`).
 * Each call is checked against every limit first and recorded only if all pass, so a denied call changes
 * nothing. Use a shared implementation of `UsageRecorder` when more than one
 * process verifies the same tokens. */
export class UsageTracker implements UsageRecorder {
  private readonly usage = new Map<string, TokenUsage>();

  checkAndRecord(claims: CapabilityClaims, amount = 0): void {
    this.checkAndRecordChain([claims], amount);
  }

  /** For a delegated token pass `[parent, child]`: every child of one parent
   * shares the parent's record, so the parent's limits are a ceiling across
   * all its children combined, and a delegate cannot mint N siblings to
   * multiply the parent's allowance by N. */
  checkAndRecordChain(chain: readonly CapabilityClaims[], amount = 0): void {
    if (chain.length === 0) throw new RangeError("chain must contain at least one token");
    if (new Set(chain.map(usageKey)).size !== chain.length) {
      throw new ConstraintViolationError("Delegation token IDs must be distinct", "max_calls");
    }
    const spend = validatedAmount(amount);
    const now = Date.now() / 1000;
    for (const claims of chain) {
      if (now >= claims.exp + USAGE_RETENTION_AFTER_EXP_SECONDS) {
        throw new TokenExpiredError(`Token ${claims.jti} expired before its usage could be recorded`);
      }
    }
    for (const [key, record] of this.usage) {
      if (record.expiresAt <= now) this.usage.delete(key);
    }

    const pending: Array<[CapabilityClaims, TokenUsage, number[]]> = [];
    for (const claims of chain) {
      const record = this.usage.get(usageKey(claims)) ?? { calls: 0, spent: 0, timestamps: [], expiresAt: 0 };
      const { maxCalls, maxAmountUsd, rateLimitPerMin } = claims.constraints;
      // Timestamps are kept only for a token with a rate limit, so a large
      // call allowance never costs a scan of its whole history.
      const recent = rateLimitPerMin === null ? [] : record.timestamps.filter((t) => t >= now - 60);
      if (maxCalls !== null && record.calls + 1 > maxCalls) {
        throw new ConstraintViolationError(`Token ${claims.jti} already used ${record.calls}/${maxCalls} calls`, "max_calls");
      }
      if (maxAmountUsd !== null && record.spent + spend > maxAmountUsd) {
        throw new ConstraintViolationError(
          `Amount ${spend} would exceed remaining budget (${(maxAmountUsd - record.spent).toFixed(2)} of ${maxAmountUsd})`,
          "max_amount_usd",
        );
      }
      if (rateLimitPerMin !== null && recent.length + 1 > rateLimitPerMin) {
        throw new ConstraintViolationError(`Rate limit exceeded: ${recent.length}/${rateLimitPerMin} calls in last 60s`, "rate_limit_per_min");
      }
      pending.push([claims, record, recent]);
    }
    for (const [claims, record, recent] of pending) {
      record.calls += 1;
      record.spent += spend;
      if (claims.constraints.rateLimitPerMin !== null) record.timestamps = [...recent, now];
      record.expiresAt = Math.max(record.expiresAt, claims.exp + USAGE_RETENTION_AFTER_EXP_SECONDS);
      this.usage.set(usageKey(claims), record);
    }
  }
}

/** A finite, non-negative number. NaN would make every budget comparison
 * false; a negative amount would refund the budget; a boolean is a flag. */
export function validatedAmount(amount: unknown): number {
  if (typeof amount !== "number" || !Number.isFinite(amount) || amount < 0) {
    throw new ConstraintViolationError(`Amount ${String(amount)} is not a finite, non-negative number`, "max_amount_usd");
  }
  return amount;
}

function statefulLimits(claims: CapabilityClaims): string[] {
  const names: string[] = [];
  if (claims.constraints.maxCalls !== null) names.push("max_calls");
  if (claims.constraints.maxAmountUsd !== null) names.push("max_amount_usd");
  if (claims.constraints.rateLimitPerMin !== null) names.push("rate_limit_per_min");
  return names;
}

export interface VerifyAndCheckOptions extends VerifyOptions {
  /** Capability this call needs, e.g. `tool:process_payout`. */
  requiredCapability?: string;
  /** The call's actual arguments, checked against `allowed_params` pins. */
  params?: Record<string, unknown>;
  /** Monetary amount of this call, charged against `max_amount_usd`. */
  amount?: number;
  tracker?: UsageRecorder;
}

/** Verify a token and enforce everything it declares before a tool runs.
 *
 * Fails closed: a token that pins parameters is rejected when no `params`
 * are given, a token with `max_amount_usd` is rejected when no `amount` is
 * given, and stateful limits require a `tracker`. For a delegated token the
 * parent's stateful limits are charged together with the child's. */
export async function verifyAndCheck(token: string, options: VerifyAndCheckOptions): Promise<CapabilityClaims> {
  const claims = await verify(token, options);
  if (options.requiredCapability !== undefined) checkCapability(claims, options.requiredCapability);

  if (options.params !== undefined) {
    checkParams(claims, options.params);
  } else if (Object.keys(claims.constraints.allowedParams).length > 0) {
    throw new ConstraintViolationError("Token pins parameters but no call params were supplied to check them against", "allowed_params");
  }

  const parent = claims.prf ? parse(claims.prf).claims : undefined;
  const own = statefulLimits(claims);
  const inherited = parent ? statefulLimits(parent) : [];
  const tracker = options.tracker;
  if ((own.length || inherited.length) && !tracker) {
    const names = own.length ? own : inherited;
    throw new ConstraintViolationError(`Token declares ${names.join(", ")} but no usage tracker was provided`, names[0]);
  }

  const budgeted = claims.constraints.maxAmountUsd !== null || (parent?.constraints.maxAmountUsd ?? null) !== null;
  if (budgeted && options.amount === undefined) {
    throw new ConstraintViolationError("Token declares max_amount_usd but the call supplied no amount", "max_amount_usd");
  }
  const amount = options.amount === undefined ? 0 : validatedAmount(options.amount);

  if (tracker) {
    if (parent && inherited.length) {
      if (typeof tracker.checkAndRecordChain !== "function") {
        throw new ConstraintViolationError("The parent token has stateful limits; the tracker must support checkAndRecordChain", inherited[0]);
      }
      await tracker.checkAndRecordChain([parent, claims], amount);
    } else {
      await tracker.checkAndRecord(claims, amount);
    }
    // A shared tracker may answer asynchronously: re-check that the token
    // (and its parent) are still current with the same leeway as verify.
    const leewaySeconds = resolveLeeway(options);
    checkLifetime(claims, leewaySeconds, "Token");
    if (parent) checkLifetime(parent, leewaySeconds, "Parent token");
  }
  return claims;
}
