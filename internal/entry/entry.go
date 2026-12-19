// Package entry defines the log entry format: a body, its SHA-256 hash and
// the MAC that seals the hash. The hash covers the body bytes exactly as
// written, so verification never re-serializes anything.
package entry

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/segfaultpw/orangebox/internal/seal"
)

// Kind tells what an entry records.
type Kind string

// Entry kinds.
const (
	KindEvent              Kind = "event"
	KindFinding            Kind = "finding"
	KindHeartbeat          Kind = "heartbeat"
	KindNotifierConnect    Kind = "notifier_connect"
	KindNotifierDisconnect Kind = "notifier_disconnect"
	KindPrune              Kind = "prune"
	KindDaemonStart        Kind = "daemon_start"
	KindDaemonStop         Kind = "daemon_stop"
	KindSuspend            Kind = "suspend"
	KindResume             Kind = "resume"
	KindConfigLoad         Kind = "config_load"
	KindRekey              Kind = "rekey"
	KindSegmentHeader      Kind = "segment_header"
	KindRefused            Kind = "refused"
)

// Peer is the credential of the process that submitted an event.
type Peer struct {
	UID uint32 `json:"uid"`
	GID uint32 `json:"gid"`
	PID int32  `json:"pid"`
}

// Body is the hashed part of an entry.
type Body struct {
	Seq     uint64          `json:"seq"`
	TS      string          `json:"ts"`
	Prev    string          `json:"prev"`
	Kind    Kind            `json:"kind"`
	Peer    *Peer           `json:"peer,omitempty"`
	Harness string          `json:"harness,omitempty"`
	Norm    json.RawMessage `json:"norm,omitempty"`
	Raw     json.RawMessage `json:"raw,omitempty"`
	Data    json.RawMessage `json:"data,omitempty"`
}

// Line is one line of a segment file.
type Line struct {
	Hash string          `json:"hash"`
	MAC  string          `json:"mac"`
	Body json.RawMessage `json:"body"`
}

// Seal serializes b and seals it under k. The hash is the hex SHA-256 of the
// body bytes and the MAC is the hex seal.MAC of the raw 32-byte digest.
//
// Norm, Raw and Data must be valid JSON and are written as given, with two
// exceptions that keep an entry on one line: surrounding whitespace is
// dropped, and CR or LF bytes between tokens become spaces.
func Seal(b Body, k seal.Key) (Line, error) {
	body, err := b.marshal()
	if err != nil {
		return Line{}, err
	}
	sum := sha256.Sum256(body)
	mac := seal.MAC(k, sum[:])
	return Line{Hash: hex.EncodeToString(sum[:]), MAC: hex.EncodeToString(mac[:]), Body: body}, nil
}

// Decode parses the body.
func (l Line) Decode() (Body, error) {
	var b Body
	if err := json.Unmarshal(l.Body, &b); err != nil {
		return Body{}, fmt.Errorf("decode entry body: %w", err)
	}
	return b, nil
}

// HashOK reports whether Hash matches the stored body bytes.
func (l Line) HashOK() bool {
	sum := sha256.Sum256(l.Body)
	return l.Hash == hex.EncodeToString(sum[:])
}

// MACOK reports whether MAC seals Hash under k. It does not check that Hash
// matches the body; HashOK does that.
func (l Line) MACOK(k seal.Key) bool {
	sum, err := hex.DecodeString(l.Hash)
	if err != nil || len(sum) != sha256.Size {
		return false
	}
	got, err := hex.DecodeString(l.MAC)
	if err != nil {
		return false
	}
	want := seal.MAC(k, sum)
	return hmac.Equal(got, want[:])
}

// Encode renders the line as written to a segment, without the trailing
// newline. encoding/json is not used because it would compact the body and
// change the bytes the hash covers.
func (l Line) Encode() []byte {
	buf := bytes.NewBuffer(make([]byte, 0, len(l.Body)+160))
	buf.WriteString(`{"hash":`)
	writeString(buf, l.Hash)
	buf.WriteString(`,"mac":`)
	writeString(buf, l.MAC)
	buf.WriteString(`,"body":`)
	buf.Write(l.Body)
	buf.WriteByte('}')
	return buf.Bytes()
}

func (b Body) marshal() ([]byte, error) {
	buf := bytes.NewBuffer(make([]byte, 0, 256+len(b.Norm)+len(b.Raw)+len(b.Data)))
	buf.WriteString(`{"seq":`)
	buf.WriteString(strconv.FormatUint(b.Seq, 10))
	buf.WriteString(`,"ts":`)
	writeString(buf, b.TS)
	buf.WriteString(`,"prev":`)
	writeString(buf, b.Prev)
	buf.WriteString(`,"kind":`)
	writeString(buf, string(b.Kind))
	if b.Peer != nil {
		fmt.Fprintf(buf, `,"peer":{"uid":%d,"gid":%d,"pid":%d}`, b.Peer.UID, b.Peer.GID, b.Peer.PID)
	}
	if b.Harness != "" {
		buf.WriteString(`,"harness":`)
		writeString(buf, b.Harness)
	}
	for _, f := range []struct {
		name, key string
		val       json.RawMessage
	}{{"norm", `,"norm":`, b.Norm}, {"raw", `,"raw":`, b.Raw}, {"data", `,"data":`, b.Data}} {
		if len(f.val) == 0 {
			continue
		}
		v, err := oneLine(f.val)
		if err != nil {
			return nil, fmt.Errorf("entry field %s: %w", f.name, err)
		}
		buf.WriteString(f.key)
		buf.Write(v)
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

func oneLine(v json.RawMessage) ([]byte, error) {
	v = bytes.Trim(v, " \t\r\n")
	if !json.Valid(v) {
		return nil, errors.New("not valid JSON")
	}
	if !bytes.ContainsAny(v, "\r\n") {
		return v, nil
	}
	// Valid JSON cannot hold a raw CR or LF inside a string, so these bytes
	// are whitespace between tokens and a space means the same thing.
	out := bytes.Clone(v)
	for i, c := range out {
		if c == '\r' || c == '\n' {
			out[i] = ' '
		}
	}
	return out, nil
}

func writeString(buf *bytes.Buffer, s string) {
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	// Encoding a string cannot fail.
	_ = enc.Encode(s)
	buf.Truncate(buf.Len() - 1)
}
