package store

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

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
// the rekey entry. Tag is ChainTag of the root key for the ordinal, which
// only whoever holds that root can compute and anyone who is given it can
// check. It is not secret. No key state the daemon ever holds can compute
// one: the seal start state and the tag key are separate derivations of
// the root. Start is not under the tag; it is sealed with the entry that
// holds it, and it is the seq the chain's ratchet counts from.
type ChainRef struct {
	Ordinal uint64 `json:"ordinal"`
	Start   uint64 `json:"start"`
	Tag     string `json:"tag"`
}

// ChainTag is the tag of the chain with the given ordinal whose root key is
// root: seal.ChainTag under seal.TagKey of the root. Only orangebox init,
// rekey and verify, which hold a root in memory, call it; nothing the
// daemon has can compute a tag.
func ChainTag(root seal.Key, ordinal uint64) string {
	tagKey := seal.TagKey(root)
	defer seal.Wipe(&tagKey)
	return seal.ChainTag(tagKey, ordinal)
}

// ChainFileName is the file in the log directory in which orangebox init
// leaves the name of chain 0, which the store puts into the first segment
// header: the store has no key that could compute the tag. The file holds
// one ChainRef as JSON. It is public, and it is read only while the log is
// empty and the key file is at seq 1; after that the log's own headers
// carry the chains.
const ChainFileName = "seal.chain"

// chainFileMax is far above the size of a ChainRef.
const chainFileMax = 1024

// InitialChain is chain 0 of a log whose first root key is root.
func InitialChain(root seal.Key) ChainRef {
	return ChainRef{Ordinal: 0, Start: 1, Tag: ChainTag(root, 0)}
}

// EncodeChain is the content of ChainFileName for c.
func EncodeChain(c ChainRef) []byte {
	b, _ := json.Marshal(c) // two numbers and a string always encode
	return append(b, '\n')
}

// Seed writes to dir what orangebox init writes for the root key root: the
// key file with the seal start state at seq 1, and ChainFileName. The root
// itself is written nowhere. init does the same through descriptors and
// with the daemon's ownership; Seed is for tools and tests.
func Seed(dir string, root seal.Key) error {
	if err := seal.SaveState(filepath.Join(dir, KeyFileName), seal.State{Seq: 1, Key: seal.Start(root)}); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, ChainFileName), EncodeChain(InitialChain(root)), 0o640); err != nil { //nolint:gosec // the chain's name is public and group orangebox reads the log
		return fmt.Errorf("write %s: %w", ChainFileName, err)
	}
	return nil
}

// readChainFile reads chain 0 from ChainFileName, when the file is there
// and holds what init writes.
func readChainFile(root *os.Root) (ChainRef, bool) {
	fi, err := root.Lstat(ChainFileName)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > chainFileMax {
		return ChainRef{}, false
	}
	f, err := root.OpenFile(ChainFileName, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ChainRef{}, false
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, chainFileMax))
	if err != nil {
		return ChainRef{}, false
	}
	var c ChainRef
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&c) != nil || c.Ordinal != 0 || c.Start != 1 || !validTag(c.Tag) {
		return ChainRef{}, false
	}
	return c, true
}

func validTag(tag string) bool {
	b, err := hex.DecodeString(tag)
	return err == nil && len(b) == sha256.Size && strings.ToLower(tag) == tag
}

// ChainOffer is a new key chain as orangebox rekey hands it to the daemon.
// rekey holds the new root key and never passes it on: the daemon gets the
// chain's seal start state and the chain's tag, which rekey alone can
// compute. The tag covers the ordinal and not the seq the chain starts at,
// which is only settled when the daemon writes the rekey entry: however
// many entries are written between rekey reading the log and the daemon
// taking the offer, the offer stays good.
type ChainOffer struct {
	// Start is the seal start state of the chain, seal.Start of its root.
	Start seal.Key
	// Ordinal is the chain's ordinal and Tag its tag.
	Ordinal uint64
	Tag     string
}

// OfferChain makes the offer of the chain whose root key is root, to be
// chain ordinal.
func OfferChain(root seal.Key, ordinal uint64) ChainOffer {
	return ChainOffer{Start: seal.Start(root), Ordinal: ordinal, Tag: ChainTag(root, ordinal)}
}

const offerMagic = "OBXP"

// OfferSize is the size of an encoded offer.
const OfferSize = len(offerMagic) + 8 + len(seal.Key{}) + sha256.Size

// Encode is the offer as a file, which orangebox rekey leaves for the
// daemon, OfferSize bytes: the magic "OBXP", the ordinal as 8 bytes big
// endian, the 32 bytes of the seal start state, and the 32 bytes of the
// tag.
func (o ChainOffer) Encode() []byte {
	buf := make([]byte, 12, OfferSize)
	copy(buf, offerMagic)
	binary.BigEndian.PutUint64(buf[4:], o.Ordinal)
	buf = append(buf, o.Start[:]...)
	tag, _ := hex.DecodeString(o.Tag) // OfferChain made it
	return append(buf, tag...)
}

// DecodeOffer reads an encoded offer.
func DecodeOffer(data []byte) (ChainOffer, error) {
	var o ChainOffer
	if len(data) < len(offerMagic) || string(data[:4]) != offerMagic {
		return o, errors.New("it is not a key file of orangebox rekey")
	}
	if len(data) != OfferSize {
		return o, fmt.Errorf("it is %d bytes, and a key file of orangebox rekey is %d", len(data), OfferSize)
	}
	o.Ordinal = binary.BigEndian.Uint64(data[4:])
	copy(o.Start[:], data[12:])
	o.Tag = hex.EncodeToString(data[12+len(o.Start):])
	return o, nil
}

// Chains returns the key chains of the log in dir, the last being the one
// it ends in, and the seq of its last complete entry, 0 for a log without
// one; chains is nil when the log does not name them, see SegmentHeader. It
// only reads, and orangebox rekey uses it to prepare its offer beside a
// running daemon: the newest segment may be empty or end in a line that is
// still being written, and neither is taken for the end of the log.
func Chains(dir string) (chains []ChainRef, lastSeq uint64, err error) {
	segs, err := listSegments(dir)
	if err != nil {
		return nil, 0, err
	}
	if lastSeq, err = lastCompleteSeq(dir, segs); err != nil {
		return nil, 0, err
	}
	chains, _, err = chainsOf(dir, segs, len(segs) == 0, 0)
	return chains, lastSeq, err
}

// lastCompleteSeq returns the seq of the last complete line of the log, the
// one before an unterminated tail, looking back over segments that hold no
// complete line. A log without one gives 0. A last complete line that is
// not an entry is an error: nothing can be built on a guess.
func lastCompleteSeq(dir string, segs []segment) (uint64, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return 0, fmt.Errorf("open log directory: %w", err)
	}
	defer func() { _ = root.Close() }()
	for i := len(segs) - 1; i >= 0; i-- {
		rec, found, err := lastComplete(root, segs[i].name)
		if err != nil || found {
			return rec.Body.Seq, err
		}
	}
	return 0, nil
}

// LastEntry returns the entry of the last complete line of segment name in
// dir; found is false when the segment holds no complete line. It only
// reads, beside a store that may be writing.
func LastEntry(dir, name string) (rec Record, found bool, err error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return Record{}, false, fmt.Errorf("open log directory: %w", err)
	}
	defer func() { _ = root.Close() }()
	return lastComplete(root, name)
}

// EndOf returns the place just after the last complete line of segment name
// in dir, from which ReadSegment yields only what is written later. It
// reads no entry, so the size of the log does not matter, and it does not
// know the line's number: lines read from there count from 1.
func EndOf(dir, name string) (SegmentPos, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return SegmentPos{}, fmt.Errorf("open log directory: %w", err)
	}
	defer func() { _ = root.Close() }()
	f, err := openSegment(root, name)
	if err != nil {
		return SegmentPos{}, fmt.Errorf("open segment: %w", err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return SegmentPos{}, fmt.Errorf("stat segment: %w", err)
	}
	end, err := lastIndexByte(f, fi.Size(), '\n')
	if err != nil {
		return SegmentPos{}, err
	}
	return SegmentPos{Offset: end + 1}, nil
}

func lastComplete(root *os.Root, name string) (rec Record, found bool, err error) {
	f, err := openSegment(root, name)
	if err != nil {
		return rec, false, fmt.Errorf("open segment: %w", err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return rec, false, fmt.Errorf("stat segment: %w", err)
	}
	end, err := lastIndexByte(f, fi.Size(), '\n')
	if err != nil {
		return rec, false, err
	}
	if end < 0 {
		return rec, false, nil
	}
	start, err := lastIndexByte(f, end, '\n')
	if err != nil {
		return rec, false, err
	}
	buf := make([]byte, end-(start+1))
	if _, err := f.ReadAt(buf, start+1); err != nil {
		return rec, false, fmt.Errorf("read last entry of %s: %w", name, err)
	}
	if rec, err = parseRecord(buf, name, 0); err != nil {
		return Record{}, false, fmt.Errorf("the last complete line of %s is not an entry: %w", name, err)
	}
	if rec.Body.Seq == 0 {
		return Record{}, false, fmt.Errorf("the last complete line of %s has seq 0", name)
	}
	return rec, true, nil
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
// itself: the newest segment header lists every chain up to its own, and
// each rekey entry after it names the chain it started. So the list
// survives a prune, which always leaves a header first, and no file beside
// the log can change it once the log has an entry.
//
// The segments are read from the newest back to the first that holds a
// header. lost is the seq of a rekey entry whose key was lost, or 0: that
// rekey started no chain. fresh says the log is empty and its key file at
// seq 1, as init leaves it: chain 0 is then the one init named in
// ChainFileName. The chains are not known, and nil is returned, when
// nothing is left to tell them, or one of the rekey entries does not name
// its chain. lastRekey is the seq of the newest rekey entry read, or 0.
func chainsOf(dir string, segs []segment, fresh bool, lost uint64) (chains []ChainRef, lastRekey uint64, err error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, 0, fmt.Errorf("open log directory: %w", err)
	}
	defer func() { _ = root.Close() }()
	if len(segs) == 0 {
		if c, ok := readChainFile(root); ok && fresh {
			return []ChainRef{c}, 0, nil
		}
		return nil, 0, nil
	}
	var (
		found  bool
		rekeys []rekeyRef
	)
	for i := len(segs) - 1; i >= 0 && !found; i-- {
		h, ok, inSeg, err := segmentChain(root, segs[i].name)
		if err != nil {
			return nil, 0, err
		}
		rekeys = append(inSeg, rekeys...)
		if ok {
			chains, found = append(slices.Clone(h.Earlier), *h.Chain), true
		}
	}
	if n := len(rekeys); n > 0 {
		lastRekey = rekeys[n-1].seq
	}
	if !found {
		return nil, lastRekey, nil
	}
	for _, r := range rekeys {
		if r.seq == lost {
			continue
		}
		if r.chain == nil {
			return nil, lastRekey, nil
		}
		chains = append(chains, *r.chain)
	}
	return chains, lastRekey, nil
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
		line, _, long, rerr := readLine(r, maxLineBytes)
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			return h, false, nil, fmt.Errorf("read %s: %w", name, rerr)
		}
		if errors.Is(rerr, io.EOF) {
			// What follows the last newline is a torn line, not an entry.
			return h, found, rekeys, nil
		}
		isHeader, isRekey := bytes.Contains(line, headerMark), bytes.Contains(line, rekeyMark)
		if long || !isHeader && !isRekey {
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

// OfferNext makes, for the chain whose root key is root, the offer
// orangebox rekey would make for the log as s holds it now. It is for tools
// and tests that drive a store themselves; orangeboxd never holds a root to
// call it with.
func OfferNext(s *Store, root seal.Key) ChainOffer {
	ordinal, _ := s.NextChain()
	return OfferChain(root, ordinal)
}
