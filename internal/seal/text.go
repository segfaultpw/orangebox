package seal

import (
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"strings"
)

const (
	textPrefix   = "obx1"
	checksumLen  = 3
	textGroupLen = 4
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// EncodeRoot renders k as a string that can be written down: the key followed
// by a 3 byte checksum, base32 encoded in groups of four characters.
func EncodeRoot(k Key) string {
	sum := sha256.Sum256(k[:])
	payload := append(append(make([]byte, 0, len(k)+checksumLen), k[:]...), sum[:checksumLen]...)
	enc := b32.EncodeToString(payload)

	var sb strings.Builder
	sb.WriteString(textPrefix)
	for i := 0; i < len(enc); i += textGroupLen {
		sb.WriteByte('-')
		sb.WriteString(enc[i : i+textGroupLen])
	}
	return sb.String()
}

// DecodeRoot parses the output of EncodeRoot. Case, spaces and dashes are
// ignored, and a mistyped character is reported as a checksum failure.
func DecodeRoot(s string) (Key, error) {
	norm := strings.ToLower(strings.Join(strings.Fields(s), ""))
	norm = strings.ReplaceAll(norm, "-", "")
	rest, ok := strings.CutPrefix(norm, textPrefix)
	if !ok {
		return Key{}, fmt.Errorf("recovery code must start with %q", textPrefix)
	}
	payload, err := b32.DecodeString(strings.ToUpper(rest))
	if err != nil {
		return Key{}, fmt.Errorf("recovery code is not valid base32: %w", err)
	}
	if len(payload) != len(Key{})+checksumLen {
		return Key{}, errors.New("recovery code has the wrong length")
	}
	var k Key
	copy(k[:], payload)
	sum := sha256.Sum256(k[:])
	if string(sum[:checksumLen]) != string(payload[len(k):]) {
		return Key{}, errors.New("recovery code checksum mismatch, check for typos")
	}
	return k, nil
}
