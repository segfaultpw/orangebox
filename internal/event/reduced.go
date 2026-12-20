package event

import (
	"encoding/json"
	"strings"
)

// ReducedKey is the top-level member orangebox hook adds to an event that
// it sent as a reduced copy: the daemon did not take the whole event in
// time, and a copy small enough to be read at once was sent instead. Its
// value is a Reduction.
const ReducedKey = "orangebox_reduced"

// Reduction is what a reduced copy says of the event it was made from.
// The copy keeps the event's structure and every short value; a longer
// string keeps its head, and a container that had to go keeps the head
// of its JSON text, as a string.
type Reduction struct {
	// Reason says why the hook sent the copy.
	Reason string `json:"reason"`
	// EventBytes and EventSHA256 are the size and hash of the event as the
	// harness gave it, which is what an entry's raw holds of an event that
	// is stored whole, and what the marker of degraded mode hashes.
	EventBytes  int    `json:"event_bytes"`
	EventSHA256 string `json:"event_sha256"`
	// EnvelopeBytes and EnvelopeSHA256 are those of the whole message the
	// hook first tried to send.
	EnvelopeBytes  int    `json:"envelope_bytes"`
	EnvelopeSHA256 string `json:"envelope_sha256"`
	// Members are the top-level members the reduction changed, each with
	// the size and hash of its JSON text as the event held it: for
	// tool_input and tool_response the same as the truncation record the
	// daemon stores of a value over its cap.
	Members []Cut `json:"members,omitempty"`
	// Cut are the values the copy holds only the head of.
	Cut []Cut `json:"cut,omitempty"`
	// Unparsed says the event was not a JSON object, and Head is then the
	// beginning of its text.
	Unparsed bool   `json:"unparsed,omitempty"`
	Head     string `json:"head,omitempty"`
}

// Cut is one value a reduced copy holds only the head of.
type Cut struct {
	// Path is the value's JSON Pointer (RFC 6901) in the event.
	Path string `json:"path"`
	// Bytes and SHA256 are the size and hash of the whole value: of the
	// string's own bytes, or with JSON set, of the JSON text of an object,
	// an array or a member, whose head the copy holds as a string.
	Bytes  int    `json:"bytes"`
	SHA256 string `json:"sha256"`
	JSON   bool   `json:"json,omitempty"`
}

// CutAt returns the cut of the value at path, if the copy cut it.
func (r Reduction) CutAt(path string) (Cut, bool) {
	for _, c := range r.Cut {
		if c.Path == path {
			return c, true
		}
	}
	return Cut{}, false
}

// ReductionOf reads the marker of a reduced copy from the members of an
// event's top-level object.
func ReductionOf(top map[string]json.RawMessage) (Reduction, bool) {
	m, ok := top[ReducedKey]
	if !ok {
		return Reduction{}, false
	}
	var r Reduction
	if json.Unmarshal(m, &r) != nil || r.EventSHA256 == "" {
		return Reduction{}, false
	}
	return r, true
}

// PointerToken escapes a member name or index for a JSON Pointer.
func PointerToken(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "~", "~0"), "/", "~1")
}
