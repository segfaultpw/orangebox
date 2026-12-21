package client

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"unicode/utf8"

	"github.com/segfaultpw/orangebox/internal/event"
)

const (
	// SmallMessage is the size below which the daemon reads a message
	// without its sender's budget of large message bytes, and serves it
	// ahead of larger ones. It is the daemon's smallMessage.
	SmallMessage = 64 << 10
	// ReducedMax bounds the envelope of a reduced copy, with room to spare
	// below SmallMessage.
	ReducedMax = 60 << 10

	// The longest string a reduced copy keeps whole, to begin with, and
	// the shortest head it cuts a string to.
	firstStringMax = 4096
	lastStringMax  = 64
)

// Reduce returns a copy of the event raw whose envelope for harness is at
// most limit bytes, with the marker event.ReducedKey added as its last
// top-level member; reason goes into the marker.
//
// The copy keeps the event's structure and every value short enough: the
// hook's event name, the session, the tool and the file it names stay as
// they are, and a long string keeps its head. Strings are cut shorter and
// shorter until the copy fits; then, from the deepest level up, objects
// and arrays give way to the head of their JSON text. An event that is no
// JSON object, or one whose top level alone is too large, becomes an
// object of the marker alone, with the head of its text.
func Reduce(harness string, raw []byte, limit int, reason string) []byte {
	mark, room := newMark(harness, raw, limit, reason)
	if root, levels, ok := parseTree(raw); ok && root.kind == '{' {
		r := reducer{raw: raw, mark: mark, root: root, levels: levels}
		if out, ok := r.fits(room); ok {
			return out
		}
	}
	mark.Unparsed = true
	return unparsedCopy(raw, mark, room)
}

// ReduceHead returns the copy Reduce gives an event it cannot read: the
// marker alone, with the head of the event's text. It does not look at the
// event's structure, so its time depends on the event's size only.
func ReduceHead(harness string, raw []byte, limit int, reason string) []byte {
	mark, room := newMark(harness, raw, limit, reason)
	mark.Unparsed = true
	return unparsedCopy(raw, mark, room)
}

// newMark is the marker of a copy of raw for harness, and the room an
// envelope of limit bytes leaves the copy.
func newMark(harness string, raw []byte, limit int, reason string) (event.Reduction, int) {
	empty := Envelope(harness, nil)
	env := sha256.New()
	env.Write(empty[:len(empty)-1])
	env.Write(raw)
	env.Write(empty[len(empty)-1:])
	return event.Reduction{
		Reason:         reason,
		EventBytes:     len(raw),
		EventSHA256:    hashHex(raw),
		EnvelopeBytes:  len(empty) + len(raw),
		EnvelopeSHA256: hex.EncodeToString(env.Sum(nil)),
	}, max(limit-len(empty), 0)
}

// unparsedCopy is the marker alone, with as much of the head of raw as
// fits.
func unparsedCopy(raw []byte, mark event.Reduction, room int) []byte {
	n := len(raw)
	for {
		mark.Head = textHead(raw, n)
		out := markerOnly(mark)
		if len(out) <= room || n == 0 {
			return out
		}
		// Escaping can make the head several times longer in JSON than in
		// raw; the next try scales it down by what this one was over by.
		n = max(min(n*3/4, n*room/len(out)), 0)
	}
}

func markerOnly(mark event.Reduction) []byte {
	var buf bytes.Buffer
	buf.WriteByte('{')
	writeString(&buf, event.ReducedKey)
	buf.WriteByte(':')
	writeMarker(&buf, mark)
	buf.WriteByte('}')
	return buf.Bytes()
}

// textHead is the first n bytes of b, cut back to a rune boundary, with
// what is not UTF-8 replaced.
func textHead(b []byte, n int) string {
	n = min(n, len(b))
	return string(bytes.ToValidUTF8(b[:runeCut(b, n)], []byte("\uFFFD")))
}

// runeCut moves n back to the start of the rune it falls in, by at most
// three bytes.
func runeCut(b []byte, n int) int {
	if n >= len(b) {
		return len(b)
	}
	for i := 0; i < utf8.UTFMax-1 && n > 0 && !utf8.RuneStart(b[n]); i++ {
		n--
	}
	return n
}

func hashHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// node is one JSON value of the event, with the place of its text in it.
type node struct {
	kind       byte // '{', '[', '"', or 'l' for a number, true, false, null
	keys       []string
	kids       []*node
	str        string
	start, end int
	// level is the depth of the value below the root object, which is 0.
	level int
	// sum is the hash of the value: of the string, or of the JSON text;
	// textSum that of the JSON text of a string too.
	sum, textSum string
}

func (n *node) text(raw []byte) []byte { return raw[n.start:n.end] }

func (n *node) hash(raw []byte) string {
	if n.sum == "" {
		if n.kind == '"' {
			n.sum = hashHex([]byte(n.str))
		} else {
			n.sum = hashHex(n.text(raw))
		}
	}
	return n.sum
}

// parseTree reads raw into nodes and returns the objects and arrays of
// each level below the root, levels[0] holding those of level 1. ok is
// false for anything but exactly one JSON value.
func parseTree(raw []byte) (root *node, levels [][]*node, ok bool) {
	if !json.Valid(raw) {
		return nil, nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var parse func(level int) (*node, error)
	parse = func(level int) (*node, error) {
		start := int(dec.InputOffset())
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		n := &node{start: valueStart(raw, start), level: level}
		switch v := tok.(type) {
		case json.Delim:
			n.kind = '['
			if v == '{' {
				n.kind = '{'
			}
			if level > 0 {
				for len(levels) < level {
					levels = append(levels, nil)
				}
				levels[level-1] = append(levels[level-1], n)
			}
			for dec.More() {
				if v == '{' {
					kt, err := dec.Token()
					if err != nil {
						return nil, err
					}
					key, _ := kt.(string)
					n.keys = append(n.keys, key)
				}
				kid, err := parse(level + 1)
				if err != nil {
					return nil, err
				}
				n.kids = append(n.kids, kid)
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
		case string:
			n.kind, n.str = '"', v
		default:
			n.kind = 'l'
		}
		n.end = int(dec.InputOffset())
		return n, nil
	}
	root, err := parse(0)
	return root, levels, err == nil
}

// valueStart skips what the decoder reads before a value: blanks, and the
// colon or comma before it.
func valueStart(raw []byte, i int) int {
	for i < len(raw) {
		switch raw[i] {
		case ' ', '\t', '\r', '\n', ':', ',':
			i++
		default:
			return i
		}
	}
	return i
}

// reducer writes reduced copies of one event.
type reducer struct {
	raw  []byte
	mark event.Reduction
	root *node
	// levels holds the objects and arrays of each level below the root.
	levels [][]*node
}

// fits returns the copy with the longest strings and the fewest objects
// and arrays given way that fits in room, or false. The size of each
// choice is worked out from the sizes of the values, without writing it;
// only the choice is written, and checked.
func (r *reducer) fits(room int) ([]byte, bool) {
	// What the marker takes beyond its cuts: its fields, and a record for
	// each top-level member, as if each changed.
	var mark bytes.Buffer
	writeMarker(&mark, r.mark)
	base := len(`,:`) + quotedLen(event.ReducedKey) + mark.Len() + len(`,"cut":[]`) + len(`,"members":[]`)
	for k, key := range r.root.keys {
		base += cutSize(quotedLen("/"+event.PointerToken(key)), r.root.kids[k].end-r.root.kids[k].start, true)
	}
	type sizes struct{ open, delta []int }
	byLimit := map[int]sizes{}
	for limit := firstStringMax; limit >= lastStringMax; limit /= 2 {
		sz := sizes{delta: make([]int, len(r.levels)+1)}
		sz.open = []int{r.size(r.root, limit, 0, &sz.delta)}
		byLimit[limit] = sz
	}
	for collapse := len(r.levels) + 1; collapse >= 1; collapse-- {
		for limit := firstStringMax; limit >= lastStringMax; limit /= 2 {
			sz := byLimit[limit]
			total := base + sz.open[0]
			for level := collapse; level <= len(r.levels); level++ {
				total += sz.delta[level]
			}
			if total > room {
				continue
			}
			if out := r.build(limit, collapse); len(out) <= room {
				return out, true
			}
		}
	}
	return nil, false
}

// size returns the size of n written whole but for strings cut to limit,
// pathLen being the quoted length of its path, and adds to delta[level],
// for each object and array, what writing it as the head of its text
// instead of its members, each of those of the next level so written,
// changes the size by.
func (r *reducer) size(n *node, limit, pathLen int, delta *[]int) int {
	switch n.kind {
	case 'l':
		return n.end - n.start
	case '"':
		if len(n.str) <= limit {
			return quotedLen(n.str)
		}
		return quotedLen(n.str[:runeCut([]byte(n.str), limit)]) + cutSize(pathLen, len(n.str), false)
	}
	whole, shallow := 2, 2
	for k, kid := range n.kids {
		if k > 0 {
			whole++
			shallow++
		}
		token := strconv.Itoa(k)
		if n.kind == '{' {
			token = event.PointerToken(n.keys[k])
			whole += quotedLen(n.keys[k]) + 1
			shallow += quotedLen(n.keys[k]) + 1
		}
		kidPath := pathLen + quotedLen("/"+token) - 2
		kidSize := r.size(kid, limit, kidPath, delta)
		whole += kidSize
		if kid.kind == '{' || kid.kind == '[' {
			shallow += r.collapsedSize(kid, limit, kidPath)
		} else {
			shallow += kidSize
		}
	}
	if n != r.root {
		(*delta)[n.level] += r.collapsedSize(n, limit, pathLen) - shallow
	}
	return whole
}

func (r *reducer) collapsedSize(n *node, limit, pathLen int) int {
	return quotedLen(textHead(n.text(r.raw), limit)) + cutSize(pathLen, n.end-n.start, true)
}

// cutSize is the size of the record of a cut, and the comma before it.
func cutSize(pathLen, bytes int, isJSON bool) int {
	n := len(`,{"path":,"bytes":,"sha256":""}`) + pathLen + len(strconv.Itoa(bytes)) + 64
	if isJSON {
		n += len(`,"json":true`)
	}
	return n
}

// quotedLen is the length of s written as a JSON string by writeString.
func quotedLen(s string) int {
	n := 2
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			switch {
			case c == '"' || c == '\\' || c == '\n' || c == '\r' || c == '\t':
				n += 2
			case c < 0x20:
				n += 6
			default:
				n++
			}
			i++
			continue
		}
		r, w := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && w == 1:
			// Written as the replacement character itself.
			n += len("\uFFFD")
		case r == '\u2028' || r == '\u2029':
			n += 6
		default:
			n += w
		}
		i += w
	}
	return n
}

// build writes the copy of the event in which strings longer than limit
// keep their head, and objects and arrays at level collapse or deeper
// keep the head of their text.
func (r *reducer) build(limit, collapse int) []byte {
	var buf bytes.Buffer
	mark := r.mark
	path := make([]byte, 0, 256)
	buf.WriteByte('{')
	for k, key := range r.root.keys {
		if k > 0 {
			buf.WriteByte(',')
		}
		writeString(&buf, key)
		buf.WriteByte(':')
		path = append(path[:0], '/')
		path = append(path, event.PointerToken(key)...)
		cuts := len(mark.Cut)
		kid := r.root.kids[k]
		r.write(&buf, kid, &path, limit, collapse, &mark.Cut)
		if len(mark.Cut) > cuts {
			if kid.textSum == "" {
				kid.textSum = hashHex(kid.text(r.raw))
			}
			mark.Members = append(mark.Members, event.Cut{Path: "/" + event.PointerToken(key), Bytes: kid.end - kid.start, SHA256: kid.textSum, JSON: true})
		}
	}
	if len(r.root.keys) > 0 {
		buf.WriteByte(',')
	}
	writeString(&buf, event.ReducedKey)
	buf.WriteByte(':')
	writeMarker(&buf, mark)
	buf.WriteByte('}')
	return buf.Bytes()
}

func (r *reducer) write(buf *bytes.Buffer, n *node, path *[]byte, limit, collapse int, cuts *[]event.Cut) {
	switch {
	case n.kind == '"':
		if len(n.str) <= limit {
			writeString(buf, n.str)
			return
		}
		writeString(buf, n.str[:runeCut([]byte(n.str), limit)])
		*cuts = append(*cuts, event.Cut{Path: string(*path), Bytes: len(n.str), SHA256: n.hash(r.raw)})
	case n.kind == 'l':
		buf.Write(n.text(r.raw))
	case n.level >= collapse:
		text := n.text(r.raw)
		writeString(buf, textHead(text, limit))
		*cuts = append(*cuts, event.Cut{Path: string(*path), Bytes: len(text), SHA256: n.hash(r.raw), JSON: true})
	default:
		open, closing := byte('['), byte(']')
		if n.kind == '{' {
			open, closing = '{', '}'
		}
		buf.WriteByte(open)
		at := len(*path)
		for k, kid := range n.kids {
			if k > 0 {
				buf.WriteByte(',')
			}
			*path = append((*path)[:at], '/')
			if n.kind == '{' {
				writeString(buf, n.keys[k])
				buf.WriteByte(':')
				*path = append(*path, event.PointerToken(n.keys[k])...)
			} else {
				*path = strconv.AppendInt(*path, int64(k), 10)
			}
			r.write(buf, kid, path, limit, collapse, cuts)
		}
		*path = (*path)[:at]
		buf.WriteByte(closing)
	}
}

// writeString writes s as a JSON string, with <, > and & as they are.
func writeString(buf *bytes.Buffer, s string) {
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s) // a string always encodes
	buf.Truncate(buf.Len() - 1)
}

func writeMarker(buf *bytes.Buffer, mark event.Reduction) {
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(mark) // a struct of strings, ints, bools and slices of them always encodes
	buf.Truncate(buf.Len() - 1)
}
