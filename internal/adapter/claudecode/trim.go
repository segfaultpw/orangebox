package claudecode

import (
	"encoding/json"

	"github.com/segfaultpw/orangebox/internal/adapter"
	"github.com/segfaultpw/orangebox/internal/event"
)

// Trim implements event.Adapter.
func (Adapter) Trim(raw json.RawMessage, c event.Caps) json.RawMessage {
	return adapter.Trim(raw, c)
}
