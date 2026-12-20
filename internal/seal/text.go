package seal

import (
	"bytes"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

const (
	textPrefix   = "obx1"
	chainLen     = 4
	checksumLen  = 4
	textGroupLen = 4
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// Root is a root key and the ordinal of the key chain it is the root of.
// The ordinal is part of what the owner keeps: a root key alone can compute
// its tag for any ordinal, so a log could otherwise pass one that leaked
// off as the root of a later chain.
type Root struct {
	Key   Key
	Chain uint32
}

// Roots are the roots of chains 0, 1, 2 and so on, for keys in that order.
func Roots(keys ...Key) []Root {
	out := make([]Root, len(keys))
	for i, k := range keys {
		out[i] = Root{Key: k, Chain: uint32(i)} //nolint:gosec // an index is not negative
	}
	return out
}

func rootPayload(k Key, chain uint32) []byte {
	payload := append(make([]byte, 0, len(k)+chainLen+checksumLen), k[:]...)
	payload = binary.BigEndian.AppendUint32(payload, chain)
	sum := sha256.Sum256(payload)
	return append(payload, sum[:checksumLen]...)
}

// EncodeRoot renders the root key k of the chain with ordinal chain as a
// string that can be written down: the key, the ordinal and a 4 byte
// checksum of both, base32 encoded in groups of four characters.
func EncodeRoot(k Key, chain uint32) string {
	enc := b32.EncodeToString(rootPayload(k, chain))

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
func DecodeRoot(s string) (Root, error) {
	norm := strings.ToLower(strings.Join(strings.Fields(s), ""))
	norm = strings.ReplaceAll(norm, "-", "")
	rest, ok := strings.CutPrefix(norm, textPrefix)
	if !ok {
		return Root{}, fmt.Errorf("recovery code must start with %q", textPrefix)
	}
	payload, err := b32.DecodeString(strings.ToUpper(rest))
	if err != nil {
		return Root{}, fmt.Errorf("recovery code is not valid base32: %w", err)
	}
	var r Root
	if len(payload) != len(r.Key)+chainLen+checksumLen {
		return Root{}, errors.New("recovery code has the wrong length")
	}
	copy(r.Key[:], payload)
	r.Chain = binary.BigEndian.Uint32(payload[len(r.Key):])
	if !bytes.Equal(rootPayload(r.Key, r.Chain), payload) {
		return Root{}, errors.New("recovery code checksum mismatch, check for typos")
	}
	return r, nil
}
