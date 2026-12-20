package seal

import (
	"regexp"
	"strings"
	"testing"
)

func TestEncodeDecodeRoundTrip(t *testing.T) {
	for _, k := range []Key{fixedKey(0), fixedKey(0xFF), fixedKey(0x5A)} {
		for _, chain := range []uint32{0, 1, 300, 1<<32 - 1} {
			got, err := DecodeRoot(EncodeRoot(k, chain))
			if err != nil {
				t.Fatal(err)
			}
			if got != (Root{Key: k, Chain: chain}) {
				t.Fatalf("round trip = %x of chain %d, want %x of chain %d", got.Key, got.Chain, k, chain)
			}
		}
	}
	r, err := NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeRoot(EncodeRoot(r, 2))
	if err != nil || got != (Root{Key: r, Chain: 2}) {
		t.Fatalf("random root round trip failed: %v", err)
	}
}

func TestEncodeFormat(t *testing.T) {
	re := regexp.MustCompile(`^obx1(-[A-Z2-7]{4}){16}$`)
	r, err := NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []Key{fixedKey(0), r} {
		if s := EncodeRoot(k, 1); !re.MatchString(s) {
			t.Fatalf("%q does not match the expected format", s)
		}
	}
}

func TestDecodeRejectsTypo(t *testing.T) {
	enc := EncodeRoot(fixedKey(0x33), 5)
	body := strings.Index(enc, "-") + 1
	for i := body; i < len(enc); i++ {
		if enc[i] == '-' {
			continue
		}
		alt := byte('A')
		if enc[i] == alt {
			alt = 'B'
		}
		typo := enc[:i] + string(alt) + enc[i+1:]
		_, err := DecodeRoot(typo)
		if err == nil {
			t.Fatalf("typo at %d went undetected: %s", i, typo)
		}
		if !strings.Contains(err.Error(), "checksum") {
			t.Fatalf("typo at %d: error %q does not mention the checksum", i, err)
		}
	}
}

func TestDecodeIgnoresCaseAndSpaces(t *testing.T) {
	k := fixedKey(0x42)
	enc := EncodeRoot(k, 3)
	variants := []string{
		strings.ToLower(enc),
		strings.ReplaceAll(enc, "-", " "),
		"  " + enc + "\n",
		strings.ReplaceAll(strings.ToLower(enc), "-", ""),
		strings.ToUpper(strings.ReplaceAll(enc, "-", " \t")),
	}
	for _, v := range variants {
		got, err := DecodeRoot(v)
		if err != nil {
			t.Fatalf("%q: %v", v, err)
		}
		if got != (Root{Key: k, Chain: 3}) {
			t.Fatalf("%q decoded to the wrong key", v)
		}
	}
}

func TestDecodeRejectsMalformedInput(t *testing.T) {
	enc := EncodeRoot(fixedKey(9), 0)
	cases := map[string]string{
		"empty":          "",
		"wrong prefix":   "xyz2" + enc[4:],
		"no prefix":      strings.TrimPrefix(enc, "obx1-"),
		"truncated":      enc[:len(enc)-5],
		"extra group":    enc + "-AAAA",
		"old format":     "obx1-" + strings.Repeat("AAAA-", 13) + "AAAA",
		"bad characters": "obx1-" + strings.Repeat("1111-", 15) + "1111",
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeRoot(in); err == nil {
				t.Fatalf("%q was accepted", in)
			}
		})
	}
}

// TestCodeNamesItsChain: the same key written for two chains gives two
// codes, and a code altered to name another chain fails its checksum.
func TestCodeNamesItsChain(t *testing.T) {
	k := fixedKey(0x21)
	a, b := EncodeRoot(k, 0), EncodeRoot(k, 2)
	if a == b {
		t.Fatal("the code does not depend on the chain")
	}
	payload, err := b32.DecodeString(strings.ReplaceAll(strings.TrimPrefix(a, "obx1-"), "-", ""))
	if err != nil {
		t.Fatal(err)
	}
	payload[len(k)+chainLen-1] = 2
	if _, err := DecodeRoot("obx1" + b32.EncodeToString(payload)); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("a code moved to another chain: %v", err)
	}
	if got := Roots(k, fixedKey(1)); len(got) != 2 || got[0] != (Root{Key: k}) || got[1] != (Root{Key: fixedKey(1), Chain: 1}) {
		t.Fatalf("Roots = %+v", got)
	}
}
