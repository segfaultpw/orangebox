package seal

import (
	"bytes"
	"testing"
)

func fixedKey(b byte) Key {
	var k Key
	for i := range k {
		k[i] = b
	}
	return k
}

func TestNewRootReturnsDistinctNonZeroKeys(t *testing.T) {
	a, err := NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	if a == (Key{}) || b == (Key{}) {
		t.Fatal("NewRoot returned an all zero key")
	}
	if a == b {
		t.Fatal("NewRoot returned the same key twice")
	}
}

func TestNextIsDeterministicAndOneWay(t *testing.T) {
	k := fixedKey(7)
	first, second := Next(k), Next(k)
	if first != second {
		t.Fatal("Next is not deterministic")
	}
	if first == k {
		t.Fatal("Next(k) equals k")
	}
	if Next(first) == first {
		t.Fatal("Next reached a fixed point")
	}
}

func TestAtMatchesRepeatedNext(t *testing.T) {
	r := fixedKey(1)
	if At(r, 1) != r {
		t.Fatal("At(r, 1) must be the root")
	}
	if got, want := At(r, 4), Next(Next(Next(r))); got != want {
		t.Fatalf("At(r, 4) = %x, want %x", got, want)
	}
	if At(r, 0) != r {
		t.Fatal("At(r, 0) must clamp to the root")
	}
}

func TestMACChangesWithKeyAndHash(t *testing.T) {
	k1, k2 := fixedKey(1), fixedKey(2)
	h1, h2 := bytes.Repeat([]byte{9}, 32), bytes.Repeat([]byte{8}, 32)
	base := MAC(k1, h1)
	if base != MAC(k1, h1) {
		t.Fatal("MAC is not deterministic")
	}
	if base == MAC(k2, h1) {
		t.Fatal("MAC does not depend on the key")
	}
	if base == MAC(k1, h2) {
		t.Fatal("MAC does not depend on the hash")
	}
}
