package seal

import (
	"regexp"
	"strings"
	"testing"
)

func TestEncodeDecodeRoundTrip(t *testing.T) {
	for _, k := range []Key{fixedKey(0), fixedKey(0xFF), fixedKey(0x5A)} {
		got, err := DecodeRoot(EncodeRoot(k))
		if err != nil {
			t.Fatal(err)
		}
		if got != k {
			t.Fatalf("round trip = %x, want %x", got, k)
		}
	}
	r, err := NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeRoot(EncodeRoot(r))
	if err != nil || got != r {
		t.Fatalf("random root round trip failed: %v", err)
	}
}

func TestEncodeFormat(t *testing.T) {
	re := regexp.MustCompile(`^obx1(-[A-Z2-7]{4}){14}$`)
	r, err := NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []Key{fixedKey(0), r} {
		if s := EncodeRoot(k); !re.MatchString(s) {
			t.Fatalf("%q does not match the expected format", s)
		}
	}
}

func TestDecodeRejectsTypo(t *testing.T) {
	enc := EncodeRoot(fixedKey(0x33))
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
	enc := EncodeRoot(k)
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
		if got != k {
			t.Fatalf("%q decoded to the wrong key", v)
		}
	}
}

func TestDecodeRejectsMalformedInput(t *testing.T) {
	enc := EncodeRoot(fixedKey(9))
	cases := map[string]string{
		"empty":          "",
		"wrong prefix":   "xyz2" + enc[4:],
		"no prefix":      strings.TrimPrefix(enc, "obx1-"),
		"truncated":      enc[:len(enc)-5],
		"extra group":    enc + "-AAAA",
		"bad characters": "obx1-" + strings.Repeat("1111-", 13) + "1111",
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeRoot(in); err == nil {
				t.Fatalf("%q was accepted", in)
			}
		})
	}
}
