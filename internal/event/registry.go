package event

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
)

var (
	mu       sync.RWMutex
	adapters = map[string]Adapter{}
)

// Register makes an adapter available by name. Like database/sql.Register it
// panics on an empty or duplicate name, since that is a mistake in the
// program and not a runtime condition.
func Register(a Adapter) {
	name := a.Name()
	if name == "" {
		panic("event: Register of an adapter with no name")
	}
	mu.Lock()
	defer mu.Unlock()
	if _, dup := adapters[name]; dup {
		panic(fmt.Sprintf("event: Register called twice for adapter %q", name))
	}
	adapters[name] = a
}

// Lookup returns the adapter registered under name.
func Lookup(name string) (Adapter, bool) {
	mu.RLock()
	defer mu.RUnlock()
	a, ok := adapters[name]
	return a, ok
}

// Fallback describes a payload from an unknown harness, or one its adapter
// could not normalize. Strings holds every string leaf of valid JSON; for
// anything else it holds the payload itself as one string, so that malformed
// input is still scanned.
func Fallback(harness string, raw json.RawMessage) Event {
	e := Event{Harness: harness, Event: Other}
	if s, err := StringLeaves(raw); err == nil {
		e.Strings = s
	} else if len(raw) > 0 {
		e.Strings = []string{string(raw)}
	}
	return e
}

// StringLeaves returns every string value in a JSON document in document
// order, depth first. Object keys are not included. It returns an error when
// raw is not exactly one valid JSON value.
func StringLeaves(raw json.RawMessage) ([]string, error) {
	if !json.Valid(raw) {
		return nil, errors.New("event: not valid JSON")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	type frame struct{ object, key bool } // key: the next token is an object key
	var (
		stack []frame
		out   []string
	)
	valueDone := func() {
		if n := len(stack); n > 0 && stack[n-1].object {
			stack[n-1].key = true
		}
	}
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		d, isDelim := tok.(json.Delim)
		if isDelim && (d == '}' || d == ']') {
			stack = stack[:len(stack)-1]
			valueDone()
			continue
		}
		if n := len(stack); n > 0 && stack[n-1].object && stack[n-1].key {
			stack[n-1].key = false
			continue
		}
		if isDelim {
			stack = append(stack, frame{object: d == '{', key: d == '{'})
			continue
		}
		if s, ok := tok.(string); ok {
			out = append(out, s)
		}
		valueDone()
	}
}
