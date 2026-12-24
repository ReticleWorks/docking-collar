package collar

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"maps"
	"sync"
	"time"
)

// vaultLimit is the most live tokens of one owner.
const vaultLimit = 100

var errVaultFull = errors.New("too many live tokens")

// vault keeps values under random 256-bit tokens until they expire. It holds
// only the SHA-256 of a token, so neither memory nor the time of a lookup tells
// anything about the token itself.
type vault[T any] struct {
	mu    sync.Mutex
	items map[[sha256.Size]byte]vaultItem[T]
}

type vaultItem[T any] struct {
	value   T
	owner   string
	expires time.Time
}

func (v *vault[T]) issue(owner string, value T, life time.Duration) (string, time.Time, error) {
	var random [32]byte
	_, _ = rand.Read(random[:]) // it never fails: the program stops instead
	token := base64.RawURLEncoding.EncodeToString(random[:])
	now := time.Now()
	v.mu.Lock()
	defer v.mu.Unlock()
	owned := 0
	for key, item := range v.items {
		if !now.Before(item.expires) {
			delete(v.items, key)
		} else if item.owner == owner {
			owned++
		}
	}
	if owned >= vaultLimit {
		return "", time.Time{}, errVaultFull
	}
	if v.items == nil {
		v.items = map[[sha256.Size]byte]vaultItem[T]{}
	}
	expires := now.Add(life)
	v.items[sha256.Sum256([]byte(token))] = vaultItem[T]{value, owner, expires}
	return token, expires, nil
}

func (v *vault[T]) find(token string) (T, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	item, ok := v.items[sha256.Sum256([]byte(token))]
	if !ok || !time.Now().Before(item.expires) {
		var none T
		return none, false
	}
	return item.value, true
}

// drop removes every value that match accepts.
func (v *vault[T]) drop(match func(T) bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	maps.DeleteFunc(v.items, func(_ [sha256.Size]byte, item vaultItem[T]) bool { return match(item.value) })
}

// take removes the value that it returns, so only one caller can get it. A
// value that accept refuses stays.
func (v *vault[T]) take(token string, accept func(T) bool) (T, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	key := sha256.Sum256([]byte(token))
	item, ok := v.items[key]
	if !ok || !time.Now().Before(item.expires) || !accept(item.value) {
		var none T
		return none, false
	}
	delete(v.items, key)
	return item.value, true
}
