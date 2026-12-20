package store

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"

	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/seal"
)

// ChainRef names one key chain of a log: the run of entries sealed from
// one root key.
//
//	{"ordinal":1,"start":12,"tag":"<64 hex digits>"}
//
// Ordinal counts the chains from 0, the chain that init started; each
// rekey that takes effect starts the next. Start is the seq of the first
// entry the chain's root key sealed: 1 for chain 0, otherwise the seq after
// the rekey entry. Tag is ChainTag of the root key, which only whoever
// holds that root can compute and anyone who is given it can check. It is
// not secret.
type ChainRef struct {
	Ordinal uint64 `json:"ordinal"`
	Start   uint64 `json:"start"`
	Tag     string `json:"tag"`
}

// chainTagLabel separates the tag from every other use of a root key.
const chainTagLabel = "orangebox chain"

// ChainTag is the tag of the chain with the given ordinal and start whose
// root key is root: the hex HMAC-SHA256, keyed with root, of the label
// "orangebox chain" followed by the ordinal and the start, each as 8 bytes
// big endian.
func ChainTag(root seal.Key, ordinal, start uint64) string {
	mac := hmac.New(sha256.New, root[:])
	mac.Write([]byte(chainTagLabel))
	var n [16]byte
	binary.BigEndian.PutUint64(n[:8], ordinal)
	binary.BigEndian.PutUint64(n[8:], start)
	mac.Write(n[:])
	return hex.EncodeToString(mac.Sum(nil))
}

// SegmentHeader is the data of a segment_header entry, the first entry of
// every segment.
//
//	{"prev_segment":"20261219-000000000001.jsonl","chain":{"ordinal":1,"start":12,"tag":"<hex>"},"earlier":[{"ordinal":0,"start":1,"tag":"<hex>"}]}
//
// PrevSegment is the name of the segment written before this one, empty in
// the first segment of a log. Chain is the key chain in force when the
// header was written, and Earlier every chain before it, in order; Earlier
// is left out for chain 0. A rekey whose key was lost starts no chain and
// appears in neither. Once the segments before this one are pruned, the
// header is what tells verify which key seals the first entry left, and
// which keys belong to chains that are gone.
//
// Chain is nil only when the store no longer knows its chains, because the
// log it was started on had lost every header: such a log does not verify.
type SegmentHeader struct {
	PrevSegment string     `json:"prev_segment"`
	Chain       *ChainRef  `json:"chain,omitempty"`
	Earlier     []ChainRef `json:"earlier,omitempty"`
}

// ParseSegmentHeader reads the data of a segment_header entry.
func ParseSegmentHeader(data json.RawMessage) (SegmentHeader, error) {
	var h SegmentHeader
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&h); err != nil {
		return SegmentHeader{}, fmt.Errorf("decode segment header: %w", err)
	}
	return h, nil
}

// RekeyData is the data of a rekey entry, the last entry the old chain
// seals.
//
//	{"next_seq":12,"chain":{"ordinal":1,"start":12,"tag":"<hex>"}}
//
// NextSeq is the seq of the first entry of the new chain, the one after
// the rekey entry, and Chain names the new chain; its Start equals NextSeq.
// Chain is nil only when the store no longer knows its chains, see
// SegmentHeader.
type RekeyData struct {
	NextSeq uint64    `json:"next_seq"`
	Chain   *ChainRef `json:"chain,omitempty"`
}

// ParseRekey reads the data of a rekey entry.
func ParseRekey(data json.RawMessage) (RekeyData, error) {
	var d RekeyData
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return RekeyData{}, fmt.Errorf("decode rekey data: %w", err)
	}
	return d, nil
}

var (
	headerMark = []byte(`"kind":"` + string(entry.KindSegmentHeader) + `"`)
	rekeyMark  = []byte(`"kind":"` + string(entry.KindRekey) + `"`)
)

// chainsOf returns the chains of the log, the last being the one it ends
// in, as the next segment header is to name them. They are in the log
// itself and nowhere else: the newest segment header lists every chain up
// to its own, and each rekey entry after it names the chain it started. So
// the list survives a prune, which always leaves a header first, and no
// file beside the log can change it.
//
// The segments are read from the newest back to the first that holds a
// header. lost is the seq of a rekey entry whose key was lost, or 0: that
// rekey started no chain. root is the state of an empty log's key file,
// which at seq 1 holds the root of chain 0. The chains are not known, and
// nil is returned, when no header is left to tell them, or one of the
// rekey entries does not name its chain.
func chainsOf(dir string, segs []segment, st seal.State, lost uint64) ([]ChainRef, error) {
	if len(segs) == 0 {
		if st.Seq != 1 {
			return nil, nil
		}
		return []ChainRef{{Ordinal: 0, Start: 1, Tag: ChainTag(st.Key, 0, 1)}}, nil
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open log directory: %w", err)
	}
	defer func() { _ = root.Close() }()
	var (
		chains []ChainRef
		found  bool
		rekeys []rekeyRef
	)
	for i := len(segs) - 1; i >= 0 && !found; i-- {
		h, ok, inSeg, err := segmentChain(root, segs[i].name)
		if err != nil {
			return nil, err
		}
		rekeys = append(inSeg, rekeys...)
		if ok {
			chains, found = append(slices.Clone(h.Earlier), *h.Chain), true
		}
	}
	if !found {
		return nil, nil
	}
	for _, r := range rekeys {
		if r.seq == lost {
			continue
		}
		if r.chain == nil {
			return nil, nil
		}
		chains = append(chains, *r.chain)
	}
	return chains, nil
}

// rekeyRef is a rekey entry and the chain it names.
type rekeyRef struct {
	seq   uint64
	chain *ChainRef
}

// segmentChain returns the last header of segment name that names its
// chain, and the rekey entries after it, or all of them when there is no
// such header. Only the lines that hold the mark of one of the two kinds
// are parsed, so a full segment costs one read.
func segmentChain(root *os.Root, name string) (h SegmentHeader, found bool, rekeys []rekeyRef, err error) {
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
			if sh, herr := ParseSegmentHeader(rec.Body.Data); herr == nil && sh.Chain != nil {
				h, found, rekeys = sh, true, nil
			}
		case isHandover(rec):
			d, _ := ParseRekey(rec.Body.Data) // isHandover read it
			rekeys = append(rekeys, rekeyRef{seq: rec.Body.Seq, chain: d.Chain})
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
