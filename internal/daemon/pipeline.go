package daemon

import (
	"encoding/base64"
	"encoding/json"

	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/event"
	"github.com/segfaultpw/orangebox/internal/store"
)

// unknownHarness names the harness of a message that is not a valid
// envelope.
const unknownHarness = "unknown"

// process stores one request, acks it, then runs the observers, so
// detection never delays the hook.
func (d *Daemon) process(r *request) {
	dr, ev := d.draft(r)
	b, ok := d.append(dr)
	close(r.done)
	if ok {
		d.observe(b, &ev)
	}
}

// draft builds the event entry for a request. Nothing is dropped: a message
// that cannot be used as an envelope is stored base64-encoded as raw.
func (d *Daemon) draft(r *request) (store.Draft, event.Event) {
	if !r.cut {
		if harness, raw, ok := parseEnvelope(r.msg); ok {
			return d.eventDraft(r.peer, harness, raw)
		}
	}
	ev := event.Fallback(unknownHarness, r.msg)
	return store.Draft{
		Kind:    entry.KindEvent,
		Peer:    r.peer,
		Harness: unknownHarness,
		Norm:    normJSON(ev),
		Raw:     unparsed(r.msg, r.cut),
	}, ev
}

func (d *Daemon) eventDraft(peer *entry.Peer, harness string, raw json.RawMessage) (store.Draft, event.Event) {
	var ev event.Event
	if a, ok := event.Lookup(harness); ok {
		raw = a.Trim(raw, event.Caps{InputMax: d.cfg.InputMaxBytes, ResponseMax: d.cfg.ResponseMaxBytes})
		var err error
		if ev, err = a.Normalize(raw); err != nil {
			ev = event.Fallback(harness, raw)
		}
	} else {
		ev = event.Fallback(harness, raw)
	}
	return store.Draft{Kind: entry.KindEvent, Peer: peer, Harness: harness, Norm: normJSON(ev), Raw: raw}, ev
}

// parseEnvelope accepts {"v":1,"harness":"<non-empty>","event":<any JSON>}.
func parseEnvelope(msg []byte) (string, json.RawMessage, bool) {
	var env struct {
		V       *int            `json:"v"`
		Harness *string         `json:"harness"`
		Event   json.RawMessage `json:"event"`
	}
	if err := json.Unmarshal(msg, &env); err != nil {
		return "", nil, false
	}
	if env.V == nil || *env.V != 1 || env.Harness == nil || *env.Harness == "" || len(env.Event) == 0 {
		return "", nil, false
	}
	return *env.Harness, env.Event, true
}

func unparsed(msg []byte, cut bool) json.RawMessage {
	b, _ := json.Marshal(struct { // a string and a bool always encode
		B64       string `json:"unparsed_b64"`
		Truncated bool   `json:"truncated,omitempty"`
	}{base64.StdEncoding.EncodeToString(msg), cut})
	return b
}

func normJSON(ev event.Event) json.RawMessage {
	b, _ := json.Marshal(ev) // an Event holds only strings and string slices
	return b
}

// observe runs every observer on a stored event and appends their drafts.
// An observer that panics loses its drafts for this entry, not the daemon.
func (d *Daemon) observe(b entry.Body, ev *event.Event) {
	for _, o := range d.observers {
		for _, dr := range d.runObserver(o, b, ev) {
			d.append(dr)
		}
	}
}

func (d *Daemon) runObserver(o Observer, b entry.Body, ev *event.Event) (drafts []store.Draft) {
	defer func() {
		if p := recover(); p != nil {
			d.log.Printf("observer %T panicked on entry %d: %v", o, b.Seq, p)
			drafts = nil
		}
	}()
	return o.OnEntry(b, ev)
}
