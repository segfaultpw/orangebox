package daemon

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"

	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/event"
	"github.com/segfaultpw/orangebox/internal/store"
)

// unknownHarness names the harness of a message that is not a valid
// envelope.
const unknownHarness = "unknown"

// process stores one request, acks it, then hands the stored event to the
// observer goroutine, so detection never delays this ack or the next one.
func (d *Daemon) process(r *request) {
	dr, ev := d.draft(r)
	b, ok := d.append(dr)
	close(r.done)
	if ok && len(d.observers) > 0 {
		d.enqueue(observed{b: b, ev: ev})
	}
}

// enqueue queues a stored event for the observers. While the queue is full
// it keeps appending the drafts observers send back, since the observer
// goroutine may itself be waiting to hand those over.
func (d *Daemon) enqueue(o observed) {
	for {
		select {
		case d.obsQ <- o:
			return
		case drafts := <-d.obsOut:
			d.appendAll(drafts)
		}
	}
}

// runObservers runs every observer on each queued event, in append order,
// and sends their drafts to the pipeline goroutine, which owns the store.
// It closes obsOut once obsQ is closed and empty.
func (d *Daemon) runObservers() {
	defer close(d.obsOut)
	for o := range d.obsQ {
		var drafts []store.Draft
		for _, obs := range d.observers {
			drafts = append(drafts, d.runObserver(obs, o.b, &o.ev)...)
		}
		if len(drafts) > 0 {
			d.obsOut <- drafts
		}
	}
}

// runObserver calls one observer. An observer that panics loses its drafts
// for this entry, not the daemon.
func (d *Daemon) runObserver(o Observer, b entry.Body, ev *event.Event) (drafts []store.Draft) {
	defer func() {
		if p := recover(); p != nil {
			d.log.Printf("observer %T panicked on entry %d: %v", o, b.Seq, p)
			drafts = nil
		}
	}()
	return o.OnEntry(b, ev)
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

var errNotEnvelope = errors.New("not an envelope")

// parseEnvelope accepts exactly {"v":1,"harness":"<non-empty>","event":<any
// JSON>}: those three keys in any order, exact case, each once, v the literal
// 1, and nothing but whitespace after the object. encoding/json alone would
// match keys case-insensitively, skip unknown keys and let the last
// duplicate win, so a message could carry content that is never stored.
func parseEnvelope(msg []byte) (string, json.RawMessage, bool) {
	harness, ev, err := decodeEnvelope(msg)
	return harness, ev, err == nil
}

func decodeEnvelope(msg []byte) (string, json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(msg))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return "", nil, errNotEnvelope
	}
	var (
		harness string
		ev      json.RawMessage
		seen    = map[string]bool{}
	)
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return "", nil, err
		}
		key, _ := tok.(string)
		if seen[key] {
			return "", nil, errNotEnvelope
		}
		seen[key] = true
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return "", nil, err
		}
		switch key {
		case "v":
			if string(val) != "1" {
				return "", nil, errNotEnvelope
			}
		case "harness":
			if len(val) == 0 || val[0] != '"' || json.Unmarshal(val, &harness) != nil || harness == "" {
				return "", nil, errNotEnvelope
			}
		case "event":
			ev = val
		default:
			return "", nil, errNotEnvelope
		}
	}
	if _, err := dec.Token(); err != nil {
		return "", nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return "", nil, errNotEnvelope
	}
	if len(seen) != 3 {
		return "", nil, errNotEnvelope
	}
	return harness, ev, nil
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
