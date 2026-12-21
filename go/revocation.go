package swarmauth

import (
	"strconv"
	"sync"
	"time"
)

// revocationRetentionSeconds keeps a revocation for the whole window in
// which Verify can still accept the token: its exp plus the maximum 2s
// leeway, plus the partial second that integer-second checks accept.
const revocationRetentionSeconds int64 = 3

// TokenKey is the key a revocation is stored under: the token's issuer and
// jti. A delegate chooses its child's jti, so keying by jti alone would let
// revoking that child, or the delegate's tree, revoke another grant's token
// with the same jti. The issuer is authenticated by the signature and
// length-prefixed here, so no two (iss, jti) pairs share a key. The prefix
// counts UTF-8 bytes, so every SDK files the same issuer under the same key
// (SPEC.md §9).
func TokenKey(iss, jti string) string {
	return strconv.Itoa(len(iss)) + ":" + iss + ":" + jti
}

// MemoryRevocationStore is a thread-safe, process-local RevocationStore
// (SPEC §9). Each revocation is forgotten once its token can no longer be
// accepted, so it needs no cleanup job. Use a shared store when more than one
// verifier process can accept the same token.
type MemoryRevocationStore struct {
	mu      sync.Mutex
	revoked map[string]int64
	now     func() time.Time
}

// NewMemoryRevocationStore returns an empty process-local store.
func NewMemoryRevocationStore() *MemoryRevocationStore {
	return &MemoryRevocationStore{revoked: make(map[string]int64), now: time.Now}
}

func (store *MemoryRevocationStore) purgeLocked(now int64) {
	for key, until := range store.revoked {
		if until <= now {
			delete(store.revoked, key)
		}
	}
}

func (store *MemoryRevocationStore) markLocked(key string, expiresAt, now int64) {
	until := expiresAt + revocationRetentionSeconds
	if until <= now {
		return
	}
	if until > store.revoked[key] {
		store.revoked[key] = until
	}
}

// Revoke revokes the token (iss, jti) until its signed Unix expiry time has
// passed.
func (store *MemoryRevocationStore) Revoke(iss, jti string, expiresAt int64) {
	store.mu.Lock()
	defer store.mu.Unlock()
	now := store.now().Unix()
	store.purgeLocked(now)
	store.markLocked(TokenKey(iss, jti), expiresAt, now)
}

// IsRevoked reports whether the token (iss, jti) is currently revoked.
func (store *MemoryRevocationStore) IsRevoked(iss, jti string) (bool, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.purgeLocked(store.now().Unix())
	_, revoked := store.revoked[TokenKey(iss, jti)]
	return revoked, nil
}

type childLink struct {
	key       string
	expiresAt int64
}

// MemoryDelegationRevocationStore also records delegation ancestry, so
// RevokeTree revokes a token and every registered descendant (SPEC §9).
// Revoke still revokes only one token.
type MemoryDelegationRevocationStore struct {
	MemoryRevocationStore
	children map[string]map[string]int64
}

// NewMemoryDelegationRevocationStore returns an empty process-local store.
func NewMemoryDelegationRevocationStore() *MemoryDelegationRevocationStore {
	return &MemoryDelegationRevocationStore{
		MemoryRevocationStore: MemoryRevocationStore{revoked: make(map[string]int64), now: time.Now},
		children:              make(map[string]map[string]int64),
	}
}

func (store *MemoryDelegationRevocationStore) purgeTreeLocked(now int64) {
	store.purgeLocked(now)
	for parent, kids := range store.children {
		for child, expiresAt := range kids {
			if expiresAt+revocationRetentionSeconds <= now {
				delete(kids, child)
			}
		}
		if len(kids) == 0 {
			delete(store.children, parent)
		}
	}
}

// Link records that the child token (childIss, childJTI) was derived from
// the parent token (parentIss, parentJTI). A child linked to an
// already-revoked parent is revoked at once, so a descendant minted after
// its ancestor was revoked is not left valid.
func (store *MemoryDelegationRevocationStore) Link(parentIss, parentJTI, childIss, childJTI string, childExpiresAt int64) {
	store.mu.Lock()
	defer store.mu.Unlock()
	now := store.now().Unix()
	store.purgeTreeLocked(now)
	if childExpiresAt+revocationRetentionSeconds <= now {
		return
	}
	parent, child := TokenKey(parentIss, parentJTI), TokenKey(childIss, childJTI)
	kids := store.children[parent]
	if kids == nil {
		kids = make(map[string]int64)
		store.children[parent] = kids
	}
	if childExpiresAt > kids[child] {
		kids[child] = childExpiresAt
	}
	if _, revoked := store.revoked[parent]; revoked {
		store.revokeTreeLocked(child, childExpiresAt, now)
	}
}

// RevokeTree revokes the token (iss, jti) and every registered descendant,
// at any depth.
func (store *MemoryDelegationRevocationStore) RevokeTree(iss, jti string, expiresAt int64) {
	store.mu.Lock()
	defer store.mu.Unlock()
	now := store.now().Unix()
	store.purgeTreeLocked(now)
	store.revokeTreeLocked(TokenKey(iss, jti), expiresAt, now)
}

func (store *MemoryDelegationRevocationStore) revokeTreeLocked(key string, expiresAt, now int64) {
	pending := []childLink{{key, expiresAt}}
	seen := map[string]bool{}
	for len(pending) > 0 {
		current := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if seen[current.key] {
			continue
		}
		seen[current.key] = true
		store.markLocked(current.key, current.expiresAt, now)
		for child, childExpiresAt := range store.children[current.key] {
			pending = append(pending, childLink{child, childExpiresAt})
		}
	}
}
