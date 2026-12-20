package seal

import (
	"bytes"
	"encoding/hex"
	"strings"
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
	if At(r, 1) != Start(r) || At(r, 1) == r {
		t.Fatal("At(r, 1) must be the seal start state of the root, not the root")
	}
	if got, want := At(r, 4), Next(Next(Next(Start(r)))); got != want {
		t.Fatalf("At(r, 4) = %x, want %x", got, want)
	}
	if At(r, 0) != Start(r) {
		t.Fatal("At(r, 0) must clamp to the seal start state")
	}
}

// The expected values were computed outside Go with
// openssl dgst -sha256 -mac HMAC -macopt hexkey:0707...07 and Python's hmac.
func TestNextKnownAnswer(t *testing.T) {
	got := Next(fixedKey(0x07))
	want := "54a86bdd5ebb8e5f1cd23361b14e23245dcb0b77902b173ac06e23cb16832e19"
	if hex.EncodeToString(got[:]) != want {
		t.Fatalf("Next = %x, want %s", got, want)
	}
}

func TestMACKnownAnswer(t *testing.T) {
	got := MAC(fixedKey(0x07), bytes.Repeat([]byte{0x09}, 32))
	want := "650c9bcf997fbfe17284d4977c89545d13be53ef46f67b7385061cbe993cbe84"
	if hex.EncodeToString(got[:]) != want {
		t.Fatalf("MAC = %x, want %s", got, want)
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

func hexKey(t *testing.T, s string) Key {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(Key{}) {
		t.Fatalf("bad test key %q: %v", s, err)
	}
	var k Key
	copy(k[:], b)
	return k
}

// TestDerivationsKnownAnswers pins the three derivations from a root key.
// The vectors were computed with an independent HMAC-SHA256 (openssl):
//
//	S   = HMAC(R, "orangebox seal")
//	T   = HMAC(R, "orangebox tag")
//	tag = HMAC(T, "orangebox chain" || ordinal (8 bytes BE) || start (8 bytes BE))
func TestDerivationsKnownAnswers(t *testing.T) {
	root := hexKey(t, "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	wantS := hexKey(t, vectorSealStart)
	wantT := hexKey(t, vectorTagKey)
	if got := Start(root); got != wantS {
		t.Fatalf("Start = %x, want %x", got, wantS)
	}
	if got := TagKey(root); got != wantT {
		t.Fatalf("TagKey = %x, want %x", got, wantT)
	}
	if got := ChainTag(wantT, 3, 77); got != vectorTag3At77 {
		t.Fatalf("ChainTag(T, 3, 77) = %s, want %s", got, vectorTag3At77)
	}
	if got := ChainTag(wantT, 0, 1); got != vectorTag0At1 {
		t.Fatalf("ChainTag(T, 0, 1) = %s, want %s", got, vectorTag0At1)
	}
}

func TestDerivationsAreSeparate(t *testing.T) {
	root := fixedKey(0x11)
	s, tk := Start(root), TagKey(root)
	if s == root || tk == root || s == tk {
		t.Fatal("the seal start state, the tag key and the root are not three different keys")
	}
	// The ratchet runs from the seal start state: At(root, 1) is that
	// state, never the root, and nothing the ratchet reaches is the tag key.
	if At(root, 1) != s || At(root, 2) != Next(s) || At(root, 0) != s {
		t.Fatal("At does not ratchet from the seal start state")
	}
	if Advance(s, 0) != s || Advance(s, 3) != At(root, 4) {
		t.Fatal("Advance does not step the ratchet")
	}
	k := s
	for range 1000 {
		if k == tk || k == root {
			t.Fatal("the ratchet reached the tag key or the root")
		}
		k = Next(k)
	}
	tag := ChainTag(tk, 3, 77)
	for name, other := range map[string]string{
		"another tag key":       ChainTag(TagKey(fixedKey(0x12)), 3, 77),
		"another ordinal":       ChainTag(tk, 4, 77),
		"another start":         ChainTag(tk, 3, 78),
		"the two swapped":       ChainTag(tk, 77, 3),
		"the seal state as key": ChainTag(s, 3, 77),
		"the root as key":       ChainTag(root, 3, 77),
	} {
		if other == tag {
			t.Errorf("%s gives the same tag", name)
		}
	}
	if len(tag) != 64 || strings.ToLower(tag) != tag {
		t.Fatalf("tag %q is not 64 lower-case hex digits", tag)
	}
}

func TestWipe(t *testing.T) {
	k := fixedKey(0x5a)
	Wipe(&k)
	if k != (Key{}) {
		t.Fatal("Wipe left key bytes")
	}
}

const (
	vectorSealStart = "2e5e0eb433fc518bb0cf33bf76fc28579ac7256ca5591a16ac193d6c06a25a15"
	vectorTagKey    = "c868de6f5e0a332cfc897888efe003003cc04ef22eb942b01a2a827acd78d254"
	vectorTag3At77  = "786b36c0da151999b56e05a7f7f6e4ca4ac72f262787f40e3432928ab928c2c7"
	vectorTag0At1   = "58f798747c670c4e5e803bf996f4ebf4604a677cb72f550bd953356b7a7b126f"
)
