package claudecode

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"unicode/utf8"

	"github.com/segfaultpw/orangebox/internal/event"
)

type span struct{ start, end, max int }

// Trim implements event.Adapter. Only the top-level tool_input and
// tool_response members are considered. Bytes outside a replaced value are
// copied as they were received, and raw itself is returned when no value
// exceeds its cap or raw is not a JSON object.
func (Adapter) Trim(raw json.RawMessage, c event.Caps) json.RawMessage {
	if c.InputMax <= 0 {
		c.InputMax = event.DefaultInputMax
	}
	if c.ResponseMax <= 0 {
		c.ResponseMax = event.DefaultResponseMax
	}
	spans, ok := oversized(raw, c)
	if !ok || len(spans) == 0 {
		return raw
	}

	out := make([]byte, 0, len(raw))
	last := 0
	for _, s := range spans {
		out = append(out, raw[last:s.start]...)
		out = append(out, truncation(raw[s.start:s.end], s.max)...)
		last = s.end
	}
	return append(out, raw[last:]...)
}

func oversized(raw []byte, c event.Caps) ([]span, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, false
	}
	var spans []span
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, false
		}
		key, _ := keyTok.(string)
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, false
		}
		limit := 0
		switch key {
		case "tool_input":
			limit = c.InputMax
		case "tool_response":
			limit = c.ResponseMax
		}
		if limit > 0 && len(value) > limit {
			end := int(dec.InputOffset())
			spans = append(spans, span{start: end - len(value), end: end, max: limit})
		}
	}
	if _, err := dec.Token(); err != nil {
		return nil, false
	}
	return spans, true
}

func truncation(value []byte, max int) []byte {
	cut := max
	for i := 0; i < utf8.UTFMax-1 && cut > 0 && !utf8.RuneStart(value[cut]); i++ {
		cut--
	}
	sum := sha256.Sum256(value)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	// Encoding a struct of plain values cannot fail.
	_ = enc.Encode(struct {
		Truncated bool   `json:"truncated"`
		Size      int    `json:"size"`
		SHA256    string `json:"sha256"`
		Head      string `json:"head"`
	}{true, len(value), hex.EncodeToString(sum[:]), string(value[:cut])})
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}
