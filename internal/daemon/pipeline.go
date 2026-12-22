package daemon

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/segfaultpw/orangebox/internal/detect"
	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/event"
	"github.com/segfaultpw/orangebox/internal/redact"
	"github.com/segfaultpw/orangebox/internal/store"
)

// unknownHarness names the harness of a message that is not a valid
// envelope.
const unknownHarness = "unknown"

// process stores one request, acks it, then queues the stored event for
// the observer goroutine, so detection never delays this ack or the next
// one. An event the queue has no room for is not analysed, and a finding
// says so, see skipped: the pipeline does not wait for the observers.
//
// Below the free-space floor the entry is stored without its raw, see
// degradedRaw; the observers still get the whole event. An event that
// takes its uid's rate past the flood threshold for long enough is
// followed by an intake-flood finding, written here and not through the
// observers, so that it is recorded whatever their queue holds.
func (d *Daemon) process(r *request) {
	dr, ev, wrapped, received := d.draft(r)
	d.checkSpaceFor(len(dr.Raw) + len(dr.Norm) + entryOverhead)
	whole := wholeFor(dr.Raw, received, wrapped, d.degraded)
	if d.degraded {
		dr.Raw = degradedMarker(received, wrapped, r.cut)
	}
	stored := ev
	if d.cfg.RedactSecrets {
		original := dr.Raw
		if d.redact(&dr, &stored, r, wrapped) && whole == nil && !d.degraded {
			whole = original
		}
	}
	b, ok := d.append(dr)
	close(r.done)
	now := time.Now()
	if flood, due := d.flood.note(r.peer, now, d.cfg.Flood.EventsPerSecond, time.Duration(d.cfg.Flood.SustainSeconds)*time.Second); due {
		d.append(flood)
	}
	d.limitsDue = d.limitsDue || d.flood.pending
	d.flood.pending = false
	if ok {
		d.remember(b.Seq, &stored)
	}
	if !ok || len(d.observers) == 0 {
		return
	}
	// The norm repeats the command and the paths, which the observers get
	// from the event.
	b.Norm = nil
	if whole != nil {
		// The observers read the event from whole; the stored raw would be
		// a second copy of its text in the queue.
		b.Raw = nil
	}
	if !d.obsQ.push(observed{b: b, unparsed: wrapped, whole: whole, redact: d.cfg.RedactSecrets}) {
		d.skipped(ev.Harness+"\x00"+ev.SessionID, b.Seq, now)
	}
}

// redact replaces the secrets in the raw and the norm of dr, the entry
// drafted for r, and in ev what the alerts say of the event. It reports
// whether the raw changed. The observers must still get the event as it
// came: a rule on a secret would find none in the entry.
func (d *Daemon) redact(dr *store.Draft, ev *event.Event, r *request, wrapped bool) (changed bool) {
	n := 0
	switch {
	case d.degraded:
		// The raw is a marker with nothing of the event in it.
	case wrapped:
		var msg string
		if msg, n = redact.Text(string(r.msg)); n > 0 {
			dr.Raw = unparsed([]byte(msg), r.cut)
		}
	default:
		dr.Raw, n = redact.JSON(dr.Raw)
	}
	norm, k := redact.JSON(dr.Norm)
	if n == 0 && k == 0 {
		return false
	}
	var clean event.Event
	_ = json.Unmarshal(norm, &clean) // the daemon wrote it
	clean.Redacted = max(n, k)
	dr.Norm = d.normJSON(clean)
	*ev = clean
	return n > 0
}

// redactFindings replaces the secrets in what the observers said of o.
func redactFindings(o *observed, drafts []store.Draft) {
	var known *redact.Known
	for i := range drafts {
		var f detect.Finding
		if drafts[i].Kind != entry.KindFinding || json.Unmarshal(drafts[i].Data, &f) != nil {
			continue
		}
		if known == nil {
			raw, msg := receivedOf(o)
			if o.unparsed {
				known = redact.KnownInText(string(msg))
			} else {
				known = redact.KnownInJSON(raw)
			}
		}
		f.Message, f.Evidence = known.Text(f.Message), known.Text(f.Evidence)
		drafts[i] = findingDraft(f)
	}
}

// wholeFor is what the observers read the event of an entry from in place
// of its raw, or nil when they read the raw: raw is the raw the entry was
// drafted with and received the event as it came, see draft. A raw that
// was trimmed, or one replaced by the marker of degraded mode, holds less
// than came, and detection is to read the whole of it.
func wholeFor(raw, received json.RawMessage, wrapped, degraded bool) json.RawMessage {
	switch {
	case wrapped:
		// The wrapper of a message that is no envelope is never trimmed.
		if degraded {
			return raw
		}
	case degraded || !bytes.Equal(raw, received):
		// A copy: received is a part of the buffer the message was read
		// into, which can be much larger than the event.
		return bytes.Clone(received)
	}
	return nil
}

// runObservers runs every observer on each queued event, in append order,
// and sends their drafts to the pipeline goroutine, which owns the store.
// It closes obsOut once the queue is closed and empty, or given up.
func (d *Daemon) runObservers() {
	defer close(d.obsOut)
	for {
		o, ok := d.obsQ.pop()
		if !ok {
			return
		}
		ev := eventOf(&o)
		var drafts []store.Draft
		for _, obs := range d.observers {
			drafts = append(drafts, d.runObserver(obs, o.b, &ev)...)
		}
		if o.redact {
			redactFindings(&o, drafts)
		}
		if len(drafts) > 0 {
			// A queue that was given up has counted this event as not
			// analysed; no one takes its drafts.
			if !d.obsQ.hand() {
				return
			}
			d.obsOut <- drafts
		}
		d.obsQ.done()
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
//
// The event is returned for what the pipeline needs of it; the observers
// get theirs from the stored entry, see eventOf, and wrapped says its raw
// is the wrapper of such a message. received is the event as it came,
// before anything was trimmed: the envelope's event value, or the whole of
// a message that is no envelope.
func (d *Daemon) draft(r *request) (dr store.Draft, ev event.Event, wrapped bool, received []byte) {
	if !r.cut {
		// An event nested so deep that its entry could not be read back is
		// kept like a message that is no envelope: whole, and encoded.
		if harness, raw, ok := parseEnvelope(r.msg); ok && entry.Fits(raw) {
			dr, ev = d.eventDraft(r.peer, harness, raw)
			return dr, ev, false, raw
		}
	}
	ev = event.Fallback(unknownHarness, r.msg)
	return store.Draft{
		Kind:    entry.KindEvent,
		Peer:    r.peer,
		Harness: unknownHarness,
		Norm:    d.normJSON(ev),
		Raw:     unparsed(r.msg, r.cut),
	}, ev, true, r.msg
}

// eventDraft normalizes the event before its raw is trimmed: a tool input
// over the cap is replaced in the raw by its head, from which the command,
// the paths and the content can no longer be read.
func (d *Daemon) eventDraft(peer *entry.Peer, harness string, raw json.RawMessage) (store.Draft, event.Event) {
	var ev event.Event
	if a, ok := event.Lookup(harness); ok {
		var err error
		if ev, err = a.Normalize(raw); err != nil {
			ev = event.Fallback(harness, raw)
		}
		raw = a.Trim(raw, event.Caps{InputMax: d.cfg.InputMaxBytes, ResponseMax: d.cfg.ResponseMaxBytes})
	} else {
		ev = event.Fallback(harness, raw)
	}
	return store.Draft{Kind: entry.KindEvent, Peer: peer, Harness: harness, Norm: d.normJSON(ev), Raw: raw}, ev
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
		// The value is taken as a part of msg, not as a copy: the event of
		// a large message is megabytes.
		var size valueSize
		if err := dec.Decode(&size); err != nil {
			return "", nil, err
		}
		end := dec.InputOffset()
		val := json.RawMessage(msg[end-int64(size) : end])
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

// valueSize takes the length of a JSON value as the decoder hands it over,
// without keeping the value.
type valueSize int64

func (v *valueSize) UnmarshalJSON(b []byte) error {
	*v = valueSize(len(b))
	return nil
}

func unparsed(msg []byte, cut bool) json.RawMessage {
	b, _ := json.Marshal(struct { // a string and a bool always encode
		B64       string `json:"unparsed_b64"`
		Truncated bool   `json:"truncated,omitempty"`
	}{base64.StdEncoding.EncodeToString(msg), cut})
	return b
}

// normJSON is the norm of ev. Its command is cut to the cap the raw keeps
// a tool input whole up to.
func (d *Daemon) normJSON(ev event.Event) json.RawMessage {
	b, _ := json.Marshal(ev.Norm(d.cfg.InputMaxBytes)) // an Event holds only strings, string slices, a bool and an int
	return b
}
