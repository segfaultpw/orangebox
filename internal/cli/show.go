package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/segfaultpw/orangebox/internal/detect"
	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/store"
)

// showLimits are the Unwrap limits for show. The time budget is larger than
// the daemon's because a person is waiting for this one command, not for a
// stream of hooks.
var showLimits = detect.Limits{MaxDepth: 5, MaxBytes: 4 << 20, Budget: 2 * time.Second}

type seqFinding struct {
	seq uint64
	fd  detect.Finding
}

func runShow(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("show", stderr)
	c := addCommon(fs)
	pos, err := parseArgs(fs, args)
	if err != nil {
		return usageStatus(err, 2)
	}
	if len(pos) != 1 {
		_, _ = fmt.Fprintln(stderr, "usage: orangebox show <seq> [--dir <path>] [--config <path>]")
		return 2
	}
	seq, err := strconv.ParseUint(pos[0], 10, 64)
	if err != nil || seq == 0 {
		_, _ = fmt.Fprintf(stderr, "orangebox show: %q is not a seq\n", pos[0])
		return 2
	}
	_, dir, err := c.load()
	if err != nil {
		return fail(stderr, "%v", err)
	}
	var (
		found    []store.Record
		findings []seqFinding
	)
	for rec, err := range store.Read(dir) {
		if err != nil {
			if recoverable(err) {
				continue
			}
			return failRead(stderr, dir, err)
		}
		if rec.Body.Seq == seq {
			found = append(found, rec)
		}
		if rec.Body.Kind == entry.KindFinding {
			if fd, err := decodeFinding(rec.Body); err == nil && fd.Ref == seq && rec.Body.Seq != seq {
				findings = append(findings, seqFinding{rec.Body.Seq, fd})
			}
		}
	}
	if len(found) == 0 {
		return fail(stderr, "no entry with seq %d in %s", seq, dir)
	}
	if len(found) > 1 {
		_, _ = fmt.Fprintf(stderr, "orangebox: warning: %d entries have seq %d; run orangebox verify\n", len(found), seq)
	}
	out := bufio.NewWriter(stdout)
	fm := newFormatter(out, stdout)
	for i, rec := range found {
		if i > 0 {
			_, _ = io.WriteString(out, "\n")
		}
		writeEntry(out, fm, rec, findings)
	}
	if err := out.Flush(); err != nil {
		return fail(stderr, "write output: %s", rootCause(err))
	}
	return 0
}

// writeEntry prints every field of rec, its JSON pretty-printed, the layers
// of its command and the findings that refer to it. Errors surface at the
// caller's Flush.
func writeEntry(w io.Writer, fm *formatter, rec store.Record, findings []seqFinding) {
	b := rec.Body
	field := func(name, value string) {
		_, _ = fmt.Fprintf(w, "%-9s %s\n", name+":", value)
	}
	field("seq", strconv.FormatUint(b.Seq, 10))
	ts := clean(b.TS)
	if t, err := time.Parse(time.RFC3339Nano, b.TS); err == nil {
		ts += " (" + t.In(fm.loc).Format("2006-01-02 15:04:05 MST") + ")"
	}
	field("ts", ts)
	field("kind", clean(string(b.Kind)))
	field("segment", clean(rec.Segment))
	field("hash", clean(rec.Line.Hash))
	field("mac", clean(rec.Line.MAC))
	field("prev", clean(b.Prev))
	if b.Peer != nil {
		field("peer", fmt.Sprintf("uid %d, gid %d, pid %d", b.Peer.UID, b.Peer.GID, b.Peer.PID))
	}
	if b.Harness != "" {
		field("harness", clean(b.Harness))
	}
	for _, part := range []struct {
		name string
		raw  json.RawMessage
	}{{"norm", b.Norm}, {"raw", b.Raw}, {"data", b.Data}} {
		if len(part.raw) == 0 {
			continue
		}
		_, _ = fmt.Fprintf(w, "\n%s:\n%s\n", part.name, prettyJSON(part.raw))
	}
	writeLayers(w, b)
	if len(findings) > 0 {
		_, _ = io.WriteString(w, "\nfindings:\n")
		for _, sf := range findings {
			writeFinding(w, sf)
		}
	}
}

func writeLayers(w io.Writer, b entry.Body) {
	ev, ok := normOf(b)
	if !ok || ev.Command == "" {
		if b.Kind == entry.KindEvent {
			_, _ = io.WriteString(w, "\nlayers: none, the entry has no command\n")
		}
		return
	}
	layers, exhausted := detect.Unwrap(ev.Command, showLimits)
	if ev.CommandTruncated {
		_, _ = fmt.Fprintf(w, "\nlayers, of the first %d of the command's %d bytes, which is all the entry holds of it:\n", len(ev.Command), ev.CommandBytes)
	} else {
		_, _ = io.WriteString(w, "\nlayers:\n")
	}
	for i, l := range layers {
		head := fmt.Sprintf("  %d  depth %d, %s", i, l.Depth, clean(l.Via))
		if l.Parent >= 0 {
			head += fmt.Sprintf(", from layer %d", l.Parent)
		}
		if l.Lang != "" && l.Lang != detect.LangShell {
			head += ", " + clean(l.Lang)
		}
		if l.Weak {
			head += ", weak"
		}
		if l.Data {
			head += ", data"
		}
		_, _ = fmt.Fprintf(w, "%s\n     %s\n", head, clean(l.Text))
	}
	if exhausted {
		_, _ = io.WriteString(w, "  a limit stopped the unwrapping; more layers may exist\n")
	}
}

func writeFinding(w io.Writer, sf seqFinding) {
	fd := sf.fd
	_, _ = fmt.Fprintf(w, "  seq %d  %s  %s", sf.seq, strings.ToUpper(fd.Severity.String()), clean(fd.Rule))
	if fd.Message != "" {
		_, _ = fmt.Fprintf(w, ": %s", clean(fd.Message))
	}
	_, _ = fmt.Fprintf(w, " (layer %d)\n", fd.Layer)
	if fd.Evidence != "" {
		_, _ = fmt.Fprintf(w, "    evidence: %s\n", clean(fd.Evidence))
	}
	if len(fd.Related) > 0 {
		rel := make([]string, len(fd.Related))
		for i, s := range fd.Related {
			rel[i] = strconv.FormatUint(s, 10)
		}
		_, _ = fmt.Fprintf(w, "    related: seq %s\n", strings.Join(rel, ", "))
	}
}

// prettyJSON indents raw, then cleans each line, since JSON may carry
// characters such as bidirectional overrides unescaped.
func prettyJSON(raw json.RawMessage) string {
	var buf bytes.Buffer
	if err := json.Indent(&buf, raw, "  ", "  "); err != nil {
		return "  " + clean(string(raw))
	}
	lines := strings.Split(buf.String(), "\n")
	for i, l := range lines {
		lines[i] = clean(l)
	}
	return "  " + strings.Join(lines, "\n")
}
