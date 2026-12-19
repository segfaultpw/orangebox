package entry

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/segfaultpw/orangebox/internal/seal"
)

func testKey(b byte) seal.Key {
	var k seal.Key
	for i := range k {
		k[i] = b
	}
	return k
}

func sampleBody() Body {
	return Body{
		Seq:     7,
		TS:      "2026-12-19T10:11:12.000000123Z",
		Prev:    "ab",
		Kind:    KindEvent,
		Peer:    &Peer{UID: 1000, GID: 1000, PID: 4242},
		Harness: "claude-code",
		Norm:    json.RawMessage(`{"event":"tool_pre","command":"ls <dir> && echo ok"}`),
		Raw:     json.RawMessage(`{"tool_input":{"command":"ls"}}`),
	}
}

func TestSealThenHashOK(t *testing.T) {
	k := testKey(3)
	l, err := Seal(sampleBody(), k)
	if err != nil {
		t.Fatal(err)
	}
	if !l.HashOK() {
		t.Fatal("HashOK is false for a freshly sealed line")
	}
	sum := sha256.Sum256(l.Body)
	if l.Hash != hex.EncodeToString(sum[:]) {
		t.Fatalf("hash = %s, want SHA-256 of the body bytes", l.Hash)
	}
	mac := seal.MAC(k, sum[:])
	if l.MAC != hex.EncodeToString(mac[:]) {
		t.Fatalf("mac = %s, want HMAC of the raw digest under the key", l.MAC)
	}
	if !l.MACOK(k) {
		t.Fatal("MACOK is false under the sealing key")
	}
	if l.MACOK(testKey(4)) {
		t.Fatal("MACOK is true under a different key")
	}
}

func TestHashOKFailsWhenBodyByteChanges(t *testing.T) {
	l, err := Seal(sampleBody(), testKey(1))
	if err != nil {
		t.Fatal(err)
	}
	for i := range l.Body {
		tampered := l
		tampered.Body = append(json.RawMessage(nil), l.Body...)
		tampered.Body[i] ^= 0x01
		if tampered.HashOK() {
			t.Fatalf("HashOK still true after flipping byte %d", i)
		}
	}
	extended := l
	extended.Body = append(append(json.RawMessage(nil), l.Body...), ' ')
	if extended.HashOK() {
		t.Fatal("HashOK still true after appending a byte")
	}
}

func TestDecodeRoundTripKeepsRawBytesExactly(t *testing.T) {
	b := sampleBody()
	b.Raw = json.RawMessage("{ \"a\" :  1 ,\t\"b\":[ true,null ], \"c\":\"h\u00e9llo \u2713 \\u00e9 <&> \\\"q\\\"\" }")
	b.Norm = json.RawMessage(`{"x":  "\u65e5\u672c"}`)
	b.Data = json.RawMessage(`[1,  2 ,3]`)
	l, err := Seal(b, testKey(2))
	if err != nil {
		t.Fatal(err)
	}
	got, err := l.Decode()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Raw, b.Raw) {
		t.Fatalf("raw changed:\n got %s\nwant %s", got.Raw, b.Raw)
	}
	if !bytes.Equal(got.Norm, b.Norm) {
		t.Fatalf("norm changed:\n got %s\nwant %s", got.Norm, b.Norm)
	}
	if !bytes.Equal(got.Data, b.Data) {
		t.Fatalf("data changed:\n got %s\nwant %s", got.Data, b.Data)
	}
	if got.Seq != b.Seq || got.TS != b.TS || got.Prev != b.Prev || got.Kind != b.Kind || got.Harness != b.Harness {
		t.Fatalf("scalar fields changed: %+v", got)
	}
	if got.Peer == nil || *got.Peer != *b.Peer {
		t.Fatalf("peer = %+v, want %+v", got.Peer, b.Peer)
	}
}

func TestBodySerializationIsFixed(t *testing.T) {
	l, err := Seal(sampleBody(), testKey(1))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"seq":7,"ts":"2026-12-19T10:11:12.000000123Z","prev":"ab","kind":"event",` +
		`"peer":{"uid":1000,"gid":1000,"pid":4242},"harness":"claude-code",` +
		`"norm":{"event":"tool_pre","command":"ls <dir> && echo ok"},"raw":{"tool_input":{"command":"ls"}}}`
	if string(l.Body) != want {
		t.Fatalf("body =\n%s\nwant\n%s", l.Body, want)
	}
}

func TestOptionalFieldsAreOmitted(t *testing.T) {
	l, err := Seal(Body{Seq: 1, TS: "2026-12-19T00:00:00.000000000Z", Kind: KindHeartbeat}, testKey(1))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"seq":1,"ts":"2026-12-19T00:00:00.000000000Z","prev":"","kind":"heartbeat"}`
	if string(l.Body) != want {
		t.Fatalf("body = %s, want %s", l.Body, want)
	}
	got, err := l.Decode()
	if err != nil {
		t.Fatal(err)
	}
	if got.Peer != nil || got.Norm != nil || got.Raw != nil || got.Data != nil {
		t.Fatalf("omitted fields decoded as present: %+v", got)
	}
}

func TestSealKeepsEntryOnOneLine(t *testing.T) {
	b := sampleBody()
	b.Raw = json.RawMessage("\n  {\r\n  \"a\": \"x\",\n  \"b\": 2\n}\n")
	l, err := Seal(b, testKey(1))
	if err != nil {
		t.Fatal(err)
	}
	enc := l.Encode()
	if bytes.ContainsAny(enc, "\r\n") {
		t.Fatalf("encoded line contains a line break: %q", enc)
	}
	got, err := l.Decode()
	if err != nil {
		t.Fatal(err)
	}
	if want := "{    \"a\": \"x\",   \"b\": 2 }"; string(got.Raw) != want {
		t.Fatalf("raw = %q, want %q", got.Raw, want)
	}
}

func TestSealRejectsInvalidJSONFields(t *testing.T) {
	for name, mut := range map[string]func(*Body){
		"norm": func(b *Body) { b.Norm = json.RawMessage(`{"a":`) },
		"raw":  func(b *Body) { b.Raw = json.RawMessage(`not json`) },
		"data": func(b *Body) { b.Data = json.RawMessage(`{} {}`) },
	} {
		t.Run(name, func(t *testing.T) {
			b := sampleBody()
			mut(&b)
			if _, err := Seal(b, testKey(1)); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestSealEscapesStringFields(t *testing.T) {
	b := Body{Seq: 2, TS: "t", Prev: "p", Kind: Kind("we\"ird\n"), Harness: "a\\b<c>"}
	l, err := Seal(b, testKey(1))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.ContainsAny(l.Body, "\n") {
		t.Fatalf("body contains a raw newline: %q", l.Body)
	}
	got, err := l.Decode()
	if err != nil {
		t.Fatal(err)
	}
	if got.Kind != b.Kind || got.Harness != b.Harness {
		t.Fatalf("decoded %q %q, want %q %q", got.Kind, got.Harness, b.Kind, b.Harness)
	}
}

func TestEncodeParsesBackToTheSameLine(t *testing.T) {
	b := sampleBody()
	b.Raw = json.RawMessage("{ \"spaced\" :  true }")
	l, err := Seal(b, testKey(9))
	if err != nil {
		t.Fatal(err)
	}
	enc := l.Encode()
	want := `{"hash":"` + l.Hash + `","mac":"` + l.MAC + `","body":` + string(l.Body) + `}`
	if string(enc) != want {
		t.Fatalf("encoded = %s, want %s", enc, want)
	}
	var back Line
	if err := json.Unmarshal(enc, &back); err != nil {
		t.Fatal(err)
	}
	if back.Hash != l.Hash || back.MAC != l.MAC || !bytes.Equal(back.Body, l.Body) {
		t.Fatalf("parsed line differs: %+v", back)
	}
	if !back.HashOK() || !back.MACOK(testKey(9)) {
		t.Fatal("parsed line no longer verifies")
	}
}

func TestMACOKRejectsMalformedFields(t *testing.T) {
	l, err := Seal(sampleBody(), testKey(1))
	if err != nil {
		t.Fatal(err)
	}
	bad := l
	bad.Hash = "zz"
	if bad.MACOK(testKey(1)) {
		t.Fatal("MACOK accepted a non-hex hash")
	}
	bad = l
	bad.MAC = l.MAC[:10]
	if bad.MACOK(testKey(1)) {
		t.Fatal("MACOK accepted a truncated mac")
	}
}

func TestDecodeRejectsBrokenBody(t *testing.T) {
	if _, err := (Line{Body: json.RawMessage(`{"seq":"x"}`)}).Decode(); err == nil {
		t.Fatal("expected an error")
	}
}
