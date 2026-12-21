/**
 * Immediate, token-level revocation -- TypeScript counterpart to
 * swarmauth/revocation.py (SPEC.md §9).
 *
 * JCTs are short lived, but a verifier must be able to stop an otherwise
 * valid token before its expiry when an agent, session, or request is
 * compromised. `RevocationStore` is the small storage boundary `verify`
 * consults. Applications may supply their own durable/distributed
 * implementation (its methods may return Promises); `InMemoryRevocationStore`
 * is suitable for a single process.
 */

/** The key a revocation is stored under: the token's issuer and `jti`.
 * A `jti` is chosen by whoever signs the token, so a delegate could give its
 * own child another grant's `jti`. Keying by `jti` alone would then let
 * revoking that child, or the delegate's tree, revoke the other grant's token
 * too. The issuer is authenticated by the signature and length-prefixed here,
 * so no two (iss, jti) pairs share a key. The prefix counts UTF-8 bytes, so
 * every SDK files the same issuer under the same key (SPEC.md §9). */
export function tokenKey(iss: string, jti: string): string {
  if (typeof iss !== "string" || iss === "") throw new TypeError("iss must be a non-empty string");
  if (typeof jti !== "string") throw new TypeError("jti must be a string");
  return `${utf8.encode(iss).length}:${iss}:${jti}`;
}

const utf8 = new TextEncoder();

/** Storage boundary for tokens revoked through their expiry time. A token is
 * named by its issuer and `jti` together (see `tokenKey`). Methods may be
 * synchronous or return a Promise, so a shared store (Redis, a database) can
 * implement the same interface. */
export interface RevocationStore {
  /** Revoke the token `(iss, jti)` until its signed Unix expiry time (seconds). */
  revoke(iss: string, jti: string, options: { expiresAt: number }): void | Promise<void>;
  /** Return whether the token `(iss, jti)` is currently revoked. */
  isRevoked(iss: string, jti: string): boolean | Promise<boolean>;
}

/** Arguments to `DelegationRevocationStore.link`. */
export interface LinkOptions {
  parentIss: string;
  parentJti: string;
  childIss: string;
  childJti: string;
  childExpiresAt: number;
}

/** A `RevocationStore` that also records delegation ancestry, so revoking a
 * parent can revoke every child linked to it (SPEC.md §9). `attenuate` links
 * each child it mints when given such a store. */
export interface DelegationRevocationStore extends RevocationStore {
  link(options: LinkOptions): void | Promise<void>;
  revokeTree(iss: string, jti: string, options: { expiresAt: number }): void | Promise<void>;
}

/** A revocation is kept past the token's `exp` for as long as `verify` can
 * still accept the token: the maximum 2-second leeway plus the partial
 * second that integer-second lifetime checks accept. */
export const REVOCATION_RETENTION_SECONDS = 3;

function nowSeconds(): number {
  return Date.now() / 1000;
}

/** Process-local `RevocationStore` that forgets each revocation once the
 * token's own expiry has passed, so it never needs a cleanup job.
 *
 * Use a shared store when more than one verifier process can accept the
 * same token. */
export class InMemoryRevocationStore implements RevocationStore {
  protected readonly revoked = new Map<string, number>();

  protected purgeExpired(now: number): void {
    for (const [key, expiresAt] of this.revoked) {
      if (expiresAt <= now) this.revoked.delete(key);
    }
  }

  protected markRevoked(key: string, expiresAt: number, now: number): void {
    const until = expiresAt + REVOCATION_RETENTION_SECONDS;
    if (until <= now) return;
    this.revoked.set(key, Math.max(until, this.revoked.get(key) ?? 0));
  }

  revoke(iss: string, jti: string, options: { expiresAt: number }): void {
    const key = tokenKey(iss, jti);
    const now = nowSeconds();
    this.purgeExpired(now);
    this.markRevoked(key, options.expiresAt, now);
  }

  isRevoked(iss: string, jti: string): boolean {
    const key = tokenKey(iss, jti);
    this.purgeExpired(nowSeconds());
    return this.revoked.has(key);
  }
}

/** Tracks delegation ancestry so revoking an authorization also revokes
 * every registered descendant (SPEC.md §6: "revoking a parent immediately
 * revokes every registered descendant").
 *
 * Register each parent/child pair with `link` when the child is minted or
 * first seen, then call `revokeTree` to revoke a token and everything
 * derived from it, at any depth. `revoke` still revokes only the one token. */
export class InMemoryDelegationRevocationStore extends InMemoryRevocationStore implements DelegationRevocationStore {
  private readonly children = new Map<string, Map<string, number>>();

  protected override purgeExpired(now: number): void {
    super.purgeExpired(now);
    for (const [parentKey, kids] of this.children) {
      for (const [childKey, expiresAt] of kids) {
        if (expiresAt + REVOCATION_RETENTION_SECONDS <= now) kids.delete(childKey);
      }
      if (kids.size === 0) this.children.delete(parentKey);
    }
  }

  /** Record that the child token was derived from the parent token. A child
   * linked to an already-revoked parent is revoked immediately, so a
   * descendant minted after its ancestor was revoked is not left valid. */
  link(options: LinkOptions): void {
    if (options === null || typeof options !== "object") throw new TypeError("link takes one options object");
    const parentKey = tokenKey(options.parentIss, options.parentJti);
    const childKey = tokenKey(options.childIss, options.childJti);
    const now = nowSeconds();
    this.purgeExpired(now);
    if (options.childExpiresAt + REVOCATION_RETENTION_SECONDS <= now) return;
    let kids = this.children.get(parentKey);
    if (!kids) {
      kids = new Map();
      this.children.set(parentKey, kids);
    }
    kids.set(childKey, Math.max(options.childExpiresAt, kids.get(childKey) ?? 0));
    if (this.revoked.has(parentKey)) this.revokeTreeByKey(childKey, options.childExpiresAt, now);
  }

  /** Revoke one authorization and every registered descendant. */
  revokeTree(iss: string, jti: string, options: { expiresAt: number }): void {
    const key = tokenKey(iss, jti);
    const now = nowSeconds();
    this.purgeExpired(now);
    this.revokeTreeByKey(key, options.expiresAt, now);
  }

  private revokeTreeByKey(key: string, expiresAt: number, now: number): void {
    const pending: Array<[string, number]> = [[key, expiresAt]];
    const seen = new Set<string>();
    while (pending.length > 0) {
      const [current, currentExpiry] = pending.pop() as [string, number];
      if (seen.has(current)) continue;
      seen.add(current);
      this.markRevoked(current, currentExpiry, now);
      for (const child of this.children.get(current) ?? []) pending.push(child);
    }
  }
}
