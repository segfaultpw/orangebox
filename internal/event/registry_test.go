package event

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

type fakeAdapter struct{ name string }

func (f fakeAdapter) Name() string                                     { return f.name }
func (f fakeAdapter) Normalize(json.RawMessage) (Event, error)         { return Event{Harness: f.name}, nil }
func (f fakeAdapter) Trim(raw json.RawMessage, _ Caps) json.RawMessage { return raw }

func TestRegisterAndLookup(t *testing.T) {
	Register(fakeAdapter{name: "test-registry-a"})
	a, ok := Lookup("test-registry-a")
	if !ok || a.Name() != "test-registry-a" {
		t.Fatalf("Lookup = %v, %v", a, ok)
	}
	if _, ok := Lookup("test-registry-missing"); ok {
		t.Fatal("Lookup found an adapter that was never registered")
	}
}

func TestRegisterRejectsDuplicatesAndEmptyNames(t *testing.T) {
	Register(fakeAdapter{name: "test-registry-dup"})
	for name, a := range map[string]Adapter{
		"duplicate": fakeAdapter{name: "test-registry-dup"},
		"empty":     fakeAdapter{},
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Fatalf("%s name did not panic", name)
				}
			}()
			Register(a)
		}()
	}
}

func TestFallbackCollectsEveryStringLeaf(t *testing.T) {
	raw := json.RawMessage(`{"a":"one","n":5,"b":{"c":["two",true,{"d":"three"}],"e":null},"f":"four"}`)
	e := Fallback("some-harness", raw)
	if e.Harness != "some-harness" || e.Event != Other {
		t.Fatalf("event = %+v", e)
	}
	want := []string{"one", "two", "three", "four"}
	if !slices.Equal(e.Strings, want) {
		t.Fatalf("strings = %q, want %q in document order", e.Strings, want)
	}
}

func TestFallbackScansMalformedPayloadsAsText(t *testing.T) {
	for _, raw := range []string{`{"command":"rm -rf /"`, `not json at all`, `{"a":"x"} trailing`} {
		e := Fallback("h", json.RawMessage(raw))
		if e.Event != Other || !slices.Equal(e.Strings, []string{raw}) {
			t.Fatalf("Fallback(%q) = %+v, want the payload kept as one string", raw, e)
		}
	}
	if e := Fallback("h", nil); e.Event != Other || len(e.Strings) != 0 {
		t.Fatalf("Fallback(nil) = %+v", e)
	}
}

func TestStringLeaves(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want []string
	}{
		{"scalar string", `"hello"`, []string{"hello"}},
		{"array of mixed", `["a",1,null,"b",[["c"]]]`, []string{"a", "b", "c"}},
		{"keys are not leaves", `{"key":"value","k2":{"k3":"v3"}}`, []string{"value", "v3"}},
		{"empty containers", `{"a":{},"b":[],"c":"x"}`, []string{"x"}},
		{"string that looks like a key", `{"a":"b","c":"d"}`, []string{"b", "d"}},
		{"escapes are decoded", `{"a":"line\nbreak \u00e9"}`, []string{"line\nbreak \u00e9"}},
		{"no strings", `{"a":1,"b":[true,false]}`, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := StringLeaves(json.RawMessage(tt.raw))
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, tt.want) {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestStringLeavesRejectsInvalidJSON(t *testing.T) {
	for _, raw := range []string{``, `{`, `{"a":}`, `"a" "b"`, `[1,2`} {
		if _, err := StringLeaves(json.RawMessage(raw)); err == nil {
			t.Fatalf("StringLeaves(%q) did not fail", raw)
		}
	}
}

func TestStringLeavesHandlesDeepNesting(t *testing.T) {
	const depth = 5000
	raw := strings.Repeat(`{"k":`, depth) + `"deep"` + strings.Repeat(`}`, depth)
	got, err := StringLeaves(json.RawMessage(raw))
	if err != nil || !slices.Equal(got, []string{"deep"}) {
		t.Fatalf("got %q, %v", got, err)
	}
}
