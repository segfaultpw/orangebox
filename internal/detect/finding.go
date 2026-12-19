package detect

import (
	"fmt"
	"strconv"
	"unicode/utf8"
)

// Severity ranks a finding. It is written as lowercase text in JSON and
// TOML.
type Severity int

// Severities from least to most severe.
const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var severityNames = [...]string{"info", "low", "medium", "high", "critical"}

func (s Severity) valid() bool { return s >= Info && s <= Critical }

func (s Severity) String() string {
	if !s.valid() {
		return "severity(" + strconv.Itoa(int(s)) + ")"
	}
	return severityNames[s]
}

// ParseSeverity reads a severity name: info, low, medium, high or critical.
func ParseSeverity(name string) (Severity, error) {
	for i, n := range severityNames {
		if n == name {
			return Severity(i), nil
		}
	}
	return 0, fmt.Errorf("unknown severity %q", name)
}

// MarshalText implements encoding.TextMarshaler.
func (s Severity) MarshalText() ([]byte, error) {
	if !s.valid() {
		return nil, fmt.Errorf("invalid severity %d", int(s))
	}
	return []byte(severityNames[s]), nil
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (s *Severity) UnmarshalText(text []byte) error {
	v, err := ParseSeverity(string(text))
	if err != nil {
		return err
	}
	*s = v
	return nil
}

// Finding is one rule match on a command or tool call.
type Finding struct {
	Rule     string   `json:"rule"`
	Severity Severity `json:"severity"`
	Message  string   `json:"message"`
	// Layer is the depth of the layer that matched; 0 is the command as
	// received.
	Layer int `json:"layer"`
	// Evidence is the text that matched, at most maxEvidence bytes.
	Evidence string `json:"evidence"`
	// Ref is the sequence number of the entry that triggered the finding,
	// set by the engine.
	Ref     uint64   `json:"ref"`
	Related []uint64 `json:"related,omitempty"`
}

// maxEvidence bounds Finding.Evidence so that a finding stays small
// whatever the size of the command.
const maxEvidence = 200

// evidence cuts s to at most maxEvidence bytes without splitting a UTF-8
// sequence.
func evidence(s string) string {
	if len(s) <= maxEvidence {
		return s
	}
	i := maxEvidence
	// A sequence is at most four bytes long, so looking back three bytes
	// finds its start; bytes that start nothing are not a sequence to keep
	// whole.
	for k := 0; k < utf8.UTFMax-1 && !utf8.RuneStart(s[i]); k++ {
		i--
	}
	if !utf8.RuneStart(s[i]) {
		i = maxEvidence
	}
	return s[:i]
}
