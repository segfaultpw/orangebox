// Package seal implements the forward-secure key ratchet that authenticates
// the audit log. The key that signs entry N is derived from the key for entry
// N-1 by a one-way function, so a host that learns the current key cannot
// forge entries that were sealed before it.
package seal

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
)

// Key is a 256-bit HMAC key.
type Key [32]byte

var ratchetLabel = []byte("orangebox-ratchet")

// NewRoot returns a fresh random key to start a chain with.
func NewRoot() (Key, error) {
	var k Key
	if _, err := rand.Read(k[:]); err != nil {
		return Key{}, fmt.Errorf("generate root key: %w", err)
	}
	return k, nil
}

// Next returns the key for the entry after the one k signs.
func Next(k Key) Key {
	m := hmac.New(sha256.New, k[:])
	m.Write(ratchetLabel)
	var out Key
	m.Sum(out[:0])
	return out
}

// At returns the key that signs entry seq of a chain started from root.
// Sequence numbers start at 1, so At(root, 1) is root; anything lower is
// treated the same way.
func At(root Key, seq uint64) Key {
	k := root
	for i := uint64(1); i < seq; i++ {
		k = Next(k)
	}
	return k
}

// MAC authenticates an entry hash under k.
func MAC(k Key, hash []byte) [32]byte {
	m := hmac.New(sha256.New, k[:])
	m.Write(hash)
	var out [32]byte
	m.Sum(out[:0])
	return out
}
