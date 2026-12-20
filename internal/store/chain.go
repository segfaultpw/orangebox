package store

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/seal"
)

// SegmentHeader is the data of a segment_header entry, the first entry of
// every segment but the log's first.
//
//	{"prev_segment":"20261219-000000000001.jsonl","chain_start":1,"chain":0}
//
// PrevSegment is the name of the segment written before this one.
// ChainStart is the seq of the first entry the root key of the current key
// chain sealed: 1 for the chain that init started, otherwise the seq after
// the rekey entry that started the chain. Chain is the number of rekeys
// that took effect before the chain, so 0 for the first. A rekey whose key
// was lost changes neither. Once the segments before this one are pruned,
// the two fields are what tells verify which key seals the first entry
// left, and how many chains, each with a key of its own, are gone.
type SegmentHeader struct {
	PrevSegment string `json:"prev_segment"`
	ChainStart  uint64 `json:"chain_start"`
	Chain       uint64 `json:"chain"`
}

// ParseSegmentHeader reads the data of a segment_header entry. chained is
// false for a header written before the chain fields existed, which says
// nothing about its chain.
func ParseSegmentHeader(data json.RawMessage) (h SegmentHeader, chained bool, err error) {
	var raw struct {
		PrevSegment string  `json:"prev_segment"`
		ChainStart  *uint64 `json:"chain_start"`
		Chain       *uint64 `json:"chain"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return SegmentHeader{}, false, fmt.Errorf("decode segment header: %w", err)
	}
	h.PrevSegment = raw.PrevSegment
	if raw.ChainStart == nil || raw.Chain == nil {
		return h, false, nil
	}
	h.ChainStart, h.Chain = *raw.ChainStart, *raw.Chain
	return h, true, nil
}

var (
	headerMark = []byte(`"kind":"` + string(entry.KindSegmentHeader) + `"`)
	rekeyMark  = []byte(`"kind":"` + string(entry.KindRekey) + `"`)
)

// chainOf returns the start and the ordinal of the chain the log ends in,
// as the next segment header is to name them. It reads the segments from
// the newest back to the first whose header names a chain, and counts the
// rekey entries after that header; a log with no such header is counted
// from its first entry. lost is the seq of a rekey entry whose key was
// lost, or 0: that rekey started no chain.
func chainOf(dir string, segs []segment, lost uint64) (start, ord uint64, err error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return 0, 0, fmt.Errorf("open log directory: %w", err)
	}
	defer func() { _ = root.Close() }()
	start = 1
	var rekeys []uint64
	for i := len(segs) - 1; i >= 0; i-- {
		h, found, inSeg, err := segmentChain(root, segs[i].name)
		if err != nil {
			return 0, 0, err
		}
		rekeys = append(inSeg, rekeys...)
		if found {
			start, ord = h.ChainStart, h.Chain
			break
		}
	}
	for _, seq := range rekeys {
		if seq != lost {
			start, ord = seq+1, ord+1
		}
	}
	return start, ord, nil
}

// segmentChain returns the last header of segment name that names a chain,
// and the seqs of the rekey entries after it, or of all of them when there
// is no such header. Only the lines that hold the mark of one of the two
// kinds are parsed, so a full segment costs one read.
func segmentChain(root *os.Root, name string) (h SegmentHeader, found bool, rekeys []uint64, err error) {
	f, err := openSegment(root, name)
	if err != nil {
		return h, false, nil, fmt.Errorf("open segment: %w", err)
	}
	defer func() { _ = f.Close() }()
	r := bufio.NewReaderSize(f, scanChunk)
	for {
		line, rerr := r.ReadBytes('\n')
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			return h, false, nil, fmt.Errorf("read %s: %w", name, rerr)
		}
		if errors.Is(rerr, io.EOF) {
			// What follows the last newline is a torn line, not an entry.
			return h, found, rekeys, nil
		}
		isHeader, isRekey := bytes.Contains(line, headerMark), bytes.Contains(line, rekeyMark)
		if !isHeader && !isRekey {
			continue
		}
		rec, perr := parseRecord(line[:len(line)-1], name, 0)
		if perr != nil || !rec.Line.HashOK() {
			continue
		}
		switch {
		case rec.Body.Kind == entry.KindSegmentHeader:
			if sh, chained, herr := ParseSegmentHeader(rec.Body.Data); herr == nil && chained {
				h, found, rekeys = sh, true, nil
			}
		case isHandover(rec):
			rekeys = append(rekeys, rec.Body.Seq)
		}
	}
}

// advance moves the key file to st, as setState does.
//
// When a rekey entry whose key was lost lies before st, the segment header
// that names the chain still in force is first written to a new segment and
// synced. Once the key file is past the rekey entry nothing else on disk
// tells that rekey from one that took effect, so without the header a crash
// before the next rotation would make a later start count it as a chain,
// and the log would not verify once it is pruned past that entry. A failure
// to write the header does not stop the store: the rotation stays owed to
// the next entry.
func (s *Store) advance(st seal.State) error {
	if !s.accountRekey {
		return s.setState(st)
	}
	s.accountRekey = false
	s.state = st
	s.rotate, s.holdKey = true, true
	err := s.prepare(s.now())
	s.holdKey = false
	if err == nil && s.seg != nil {
		_ = s.datasync(s.seg)
	}
	return s.setState(s.state)
}
