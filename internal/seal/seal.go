// Package seal implements the forward-secure key ratchet that authenticates
// the audit log. The key that signs entry N is derived from the key for entry
// N-1 by a one-way function, so a host that learns the current key cannot
// forge entries that were sealed before it.
package seal

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
)

// Key is a 256-bit HMAC key.
type Key [32]byte

var (
	ratchetLabel = []byte("orangebox-ratchet")
	sealLabel    = []byte("orangebox seal")
	tagLabel     = []byte("orangebox tag")
	chainLabel   = []byte("orangebox chain")
)

// NewRoot returns a fresh random root key to start a chain with.
//
// A root key is what the owner is shown once and types into orangebox
// verify. It is never written to disk and never reaches the daemon: what
// seals the log is Start of it, and what names a chain is ChainTag under
// TagKey of it. Neither of the two gives the other, nor the root.
func NewRoot() (Key, error) {
	var k Key
	if _, err := rand.Read(k[:]); err != nil {
		return Key{}, fmt.Errorf("generate root key: %w", err)
	}
	return k, nil
}

func derive(k Key, label []byte, more ...[]byte) Key {
	m := hmac.New(sha256.New, k[:])
	m.Write(label)
	for _, b := range more {
		m.Write(b)
	}
	var out Key
	m.Sum(out[:0])
	return out
}

// Start returns the seal start state of the chain whose root key is root:
// HMAC-SHA256(root, "orangebox seal"). It seals the first entry of the
// chain and the ratchet runs on from it. It is as sensitive as any current
// key state, and no more: whoever holds it can seal the chain's entries
// from its start, but cannot compute a chain tag.
func Start(root Key) Key { return derive(root, sealLabel) }

// TagKey returns the key of the chain tags of the chain whose root key is
// root: HMAC-SHA256(root, "orangebox tag"). Like the root it exists only in
// the memory of orangebox init, rekey and verify.
func TagKey(root Key) Key { return derive(root, tagLabel) }

// ChainTag returns the tag of the chain with the given ordinal under
// tagKey, the TagKey of its root: the hex HMAC-SHA256, keyed with tagKey,
// of "orangebox chain" followed by the ordinal as 8 bytes big endian. The
// tag is public. It says which chain of its log a root key is, so that a
// chain cannot be passed off as another; the seq the chain starts at is not
// under it, because that is only known once the daemon writes the rekey
// entry, after the holder of the root has made the tag.
func ChainTag(tagKey Key, ordinal uint64) string {
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], ordinal)
	tag := derive(tagKey, chainLabel, n[:])
	return hex.EncodeToString(tag[:])
}

// Wipe overwrites k with zeros.
func Wipe(k *Key) { *k = Key{} }

// Next returns the key for the entry after the one k signs.
func Next(k Key) Key { return derive(k, ratchetLabel) }

// Advance returns the key steps entries after the one k signs.
func Advance(k Key, steps uint64) Key {
	for range steps {
		k = Next(k)
	}
	return k
}

// At returns the key that signs entry seq of a chain whose root key is
// root, counting the chain's first entry as 1: At(root, 1) is Start(root),
// and anything lower is treated the same way.
func At(root Key, seq uint64) Key {
	return Advance(Start(root), max(seq, 1)-1)
}

// MAC authenticates an entry hash under k.
func MAC(k Key, hash []byte) [32]byte {
	m := hmac.New(sha256.New, k[:])
	m.Write(hash)
	var out [32]byte
	m.Sum(out[:0])
	return out
}
