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

/** Storage boundary for token IDs revoked through their expiry time.
 * Methods may be synchronous or return a Promise, so a shared store (Redis,
 * a database) can implement the same interface. */
export interface RevocationStore {
  /** Revoke `jti` until its signed Unix expiry time (seconds). */
  revoke(jti: string, options: { expiresAt: number }): void | Promise<void>;
  /** Return whether `jti` is currently revoked. */
  isRevoked(jti: string): boolean | Promise<boolean>;
}

/** A `RevocationStore` that also records delegation ancestry, so revoking a
 * parent can revoke every child linked to it (SPEC.md §9). `attenuate` links
 * each child it mints when given such a store. */
export interface DelegationRevocationStore extends RevocationStore {
  link(parentJti: string, childJti: string, options: { childExpiresAt: number }): void | Promise<void>;
  revokeTree(jti: string, options: { expiresAt: number }): void | Promise<void>;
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
    for (const [jti, expiresAt] of this.revoked) {
      if (expiresAt <= now) this.revoked.delete(jti);
    }
  }

  protected markRevoked(jti: string, expiresAt: number, now: number): void {
    const until = expiresAt + REVOCATION_RETENTION_SECONDS;
    if (until <= now) return;
    this.revoked.set(jti, Math.max(until, this.revoked.get(jti) ?? 0));
  }

  revoke(jti: string, options: { expiresAt: number }): void {
    const now = nowSeconds();
    this.purgeExpired(now);
    this.markRevoked(jti, options.expiresAt, now);
  }

  isRevoked(jti: string): boolean {
    this.purgeExpired(nowSeconds());
    return this.revoked.has(jti);
  }
}

/** Tracks delegation ancestry so revoking an authorization also revokes
 * every registered descendant (SPEC.md §6: "revoking a parent immediately
 * revokes every registered descendant").
 *
 * Register each parent/child pair with `link` when the child is minted or
 * first seen, then call `revokeTree` to revoke a token and everything
 * derived from it, at any depth. `revoke` still revokes only the one `jti`. */
export class InMemoryDelegationRevocationStore extends InMemoryRevocationStore implements DelegationRevocationStore {
  private readonly children = new Map<string, Map<string, number>>();

  protected override purgeExpired(now: number): void {
    super.purgeExpired(now);
    for (const [parentJti, kids] of this.children) {
      for (const [childJti, expiresAt] of kids) {
        if (expiresAt + REVOCATION_RETENTION_SECONDS <= now) kids.delete(childJti);
      }
      if (kids.size === 0) this.children.delete(parentJti);
    }
  }

  /** Record that `childJti` was derived from `parentJti`. A child linked to
   * an already-revoked parent is revoked immediately, so a descendant
   * minted after its ancestor was revoked is not left valid. */
  link(parentJti: string, childJti: string, options: { childExpiresAt: number }): void {
    const now = nowSeconds();
    this.purgeExpired(now);
    if (options.childExpiresAt + REVOCATION_RETENTION_SECONDS <= now) return;
    let kids = this.children.get(parentJti);
    if (!kids) {
      kids = new Map();
      this.children.set(parentJti, kids);
    }
    kids.set(childJti, Math.max(options.childExpiresAt, kids.get(childJti) ?? 0));
    if (this.revoked.has(parentJti)) this.revokeTree(childJti, { expiresAt: options.childExpiresAt });
  }

  /** Revoke one authorization and every registered descendant. */
  revokeTree(jti: string, options: { expiresAt: number }): void {
    const now = nowSeconds();
    this.purgeExpired(now);
    const pending: Array<[string, number]> = [[jti, options.expiresAt]];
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
