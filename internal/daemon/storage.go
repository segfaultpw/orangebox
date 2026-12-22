package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/segfaultpw/orangebox/internal/config"
	"github.com/segfaultpw/orangebox/internal/detect"
	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/store"
)

const (
	// ruleStorageLow is the finding of free space below the floor, and
	// ruleStorageRecovered that of its return.
	ruleStorageLow       = "storage-low"
	ruleStorageRecovered = "storage-recovered"
	// spaceEvery is how often the free space is read.
	spaceEvery = 10 * time.Second
	// largeAppend is the size of an event above which the free space is
	// read again before it is written, whatever the estimate says.
	largeAppend = 64 << 10
	// spaceWait is how long a large event waits for that reading, and
	// spaceStartWait how long the start waits for the first one. The read
	// is a statfs, which answers at once unless the filesystem hangs.
	spaceWait      = 25 * time.Millisecond
	spaceStartWait = 2 * time.Second
)

// spaceFunc reads the free and the total bytes of the filesystem that
// holds dir.
type spaceFunc func(dir string) (free, total uint64, err error)

// statfsSpace is the spaceFunc of the real filesystem. Free is what an
// unprivileged process may still write.
func statfsSpace(dir string) (free, total uint64, err error) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, 0, err
	}
	bsize := uint64(st.Bsize) //nolint:gosec // a block size is positive
	return st.Bavail * bsize, st.Blocks * bsize, nil
}

// maxPercentFloor bounds what floor_percent asks for: five percent of a
// large disk is room for years of events, and the log must not lose their
// content while there is that much of it. floor_bytes is not bounded.
const maxPercentFloor = 5 << 30

// spaceFloor is the free space below which the daemon stops storing raw
// event bodies: the larger of floor_bytes and floor_percent of total, which
// counts for at most maxPercentFloor.
func spaceFloor(s config.Storage, total uint64) uint64 {
	// In two parts, so that a large total does not overflow.
	p := uint64(max(s.FloorPercent, 0)) //nolint:gosec // not negative
	pct := total/100*p + total%100*p/100
	return max(uint64(max(s.FloorBytes, 0)), min(pct, maxPercentFloor)) //nolint:gosec // not negative
}

type spaceReading struct {
	free, total uint64
	err         error
}

// upkeep is the part of the daemon that watches the disk: the free-space
// floor with its degraded mode, the count of entries the store refused, and
// retention.
type upkeep struct {
	// space reads the free space; spaceEvery, spaceWait and spaceStartWait,
	// when set, replace their defaults. Tests set them.
	space          spaceFunc
	spaceEvery     time.Duration
	spaceWait      time.Duration
	spaceStartWait time.Duration
	// readings carries the newest reading to the pipeline, and askSpace
	// asks the reader for one now. The pipeline itself never calls statfs,
	// which blocks for as long as a filesystem hangs.
	readings chan spaceReading
	askSpace chan struct{}
	// degraded says free space is below the floor: event entries are
	// stored without their raw, see degradedRaw.
	degraded bool
	// spaceKnown says a reading was taken; lastFree and lastTotal are its,
	// and written counts the bytes appended to the log since. The free
	// space is taken to be lastFree less written until the next reading.
	spaceKnown          bool
	lastFree, lastTotal uint64
	written             uint64
	// stalled says a reading that was asked for did not come in time, so
	// the next large event does not wait for one again.
	stalled   bool
	spaceErrs throttle

	lost refusedCount
	// tellingLost is set while the refused entry is being appended, whose
	// own outcome must not start that again.
	tellingLost bool

	// retention is retention_days, for the goroutine that prunes; prunes
	// carries its plans to the pipeline and pruneNow wakes it. stalledTold
	// is when that goroutine last raised retention-stalled.
	retention   atomic.Int64
	prunes      chan pruneReq
	pruneNow    chan struct{}
	stalledTold time.Time
}

// degradedRaw is the raw of an event entry written while free space is
// below the floor: the event's own bytes are not stored, only their size
// and SHA-256, and the entry keeps its norm.
//
//	{"degraded":true,"size":1834,"sha256":"<64 hex digits>"}
//
// Size and SHA256 are of the event as the daemon received it, before
// anything was trimmed: the bytes of the envelope's event value, or, with
// Unparsed set, of a whole message that was no envelope. Truncated says
// the message was longer than message_max_bytes and only that much of it
// was read and hashed.
type degradedRaw struct {
	Degraded  bool   `json:"degraded"`
	Size      int    `json:"size"`
	SHA256    string `json:"sha256"`
	Unparsed  bool   `json:"unparsed,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
}

func degradedMarker(received []byte, unparsed, truncated bool) json.RawMessage {
	sum := sha256.Sum256(received)
	b, _ := json.Marshal(degradedRaw{ // a struct of strings, ints and bools always encodes
		Degraded: true, Size: len(received), SHA256: hex.EncodeToString(sum[:]), Unparsed: unparsed, Truncated: truncated,
	})
	return b
}

// refusedData is the data of a refused entry, written with the first entry
// the store takes after it refused some:
//
//	{"count":4,"events":3,"from":"2026-12-19T10:00:00.000000000Z","to":"2026-12-19T10:00:07.250000000Z"}
//
// Count is the number of entries that could not be written between From
// and To, the times of the first and the last of them in UTC. Events is
// how many of those were events: their hooks were acked and the events are
// lost. The others were the daemon's own entries, such as heartbeats and
// findings.
type refusedData struct {
	Count  int    `json:"count"`
	Events int    `json:"events"`
	From   string `json:"from"`
	To     string `json:"to"`
}

// refusedCount counts the entries the store refused since the last refused
// entry.
type refusedCount struct {
	n, events   int
	first, last time.Time
}

func (c *refusedCount) add(k entry.Kind, now time.Time) {
	if c.n == 0 {
		c.first = now
	}
	c.n++
	c.last = now
	if k == entry.KindEvent {
		c.events++
	}
}

const refusedTime = "2006-01-02T15:04:05.000000000Z07:00"

// tellLost records the entries the store refused, now that it took one.
// When this entry is refused as well the count is kept for the next one.
func (d *Daemon) tellLost() {
	if d.lost.n == 0 || d.tellingLost {
		return
	}
	d.tellingLost = true
	defer func() { d.tellingLost = false }()
	c := d.lost
	if _, ok := d.appendData(entry.KindRefused, refusedData{
		Count: c.n, Events: c.events, From: c.first.UTC().Format(refusedTime), To: c.last.UTC().Format(refusedTime),
	}); ok {
		d.lost = refusedCount{}
	}
}

// startUpkeep reads the free space once, so that a daemon started below
// the floor starts in degraded mode, then starts the goroutines that read
// it and that prune. The returned function stops them.
func (d *Daemon) startUpkeep() (stop func()) {
	d.readings = make(chan spaceReading, 1)
	d.askSpace = make(chan struct{}, 1)
	d.prunes = make(chan pruneReq)
	d.pruneNow = make(chan struct{}, 1)
	d.retention.Store(int64(d.cfg.RetentionDays))
	if d.space == nil {
		d.space = statfsSpace
	}
	ctx, cancel := context.WithCancel(context.Background())
	// The reader is not waited for at the stop: it may be inside a statfs
	// that does not return, and it holds nothing.
	go d.readSpace(ctx, d.cfg.StateDir, orDefault(d.spaceEvery, spaceEvery))
	limit := orDefault(d.spaceStartWait, spaceStartWait)
	t := time.NewTimer(limit)
	defer t.Stop()
	select {
	case r := <-d.readings:
		d.applySpace(r, 0)
	case <-t.C:
		d.stalled = true
		d.log.Printf("free space of %s could not be read within %v at start; the storage floor is not checked until it can", d.cfg.StateDir, limit)
	}
	var wg sync.WaitGroup
	// The directory is fixed for the run; d.cfg belongs to the pipeline.
	dir := d.cfg.StateDir
	wg.Go(func() { d.retain(ctx, dir) })
	return func() {
		cancel()
		wg.Wait()
	}
}

// readSpace reads the free space at once, then every interval and whenever
// it is asked, and leaves the newest reading for the pipeline.
func (d *Daemon) readSpace(ctx context.Context, dir string, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		var r spaceReading
		r.free, r.total, r.err = d.space(dir)
		select {
		case <-d.readings:
		default:
		}
		select {
		case d.readings <- r:
		default:
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-d.askSpace:
		}
	}
}

// applySpace takes a reading. need is the size of an entry about to be
// written, which must fit above the floor as well, or 0.
//
// Below the floor a critical finding is written, once, and the daemon
// stores events without their raw until the space is back. It counts as
// back a tenth of the floor above the floor, so that space that hovers at
// the floor does not switch the mode with every reading.
func (d *Daemon) applySpace(r spaceReading, need uint64) {
	d.stalled = false
	if r.err != nil {
		if ok, held := d.spaceErrs.allow(time.Now()); ok {
			d.log.Printf("read free space of %s: %v%s", d.cfg.StateDir, r.err, heldNote(held))
		}
		return
	}
	d.spaceKnown, d.lastFree, d.lastTotal, d.written = true, r.free, r.total, 0
	floor := spaceFloor(d.cfg.Storage, r.total)
	evidence := "free=" + strconv.FormatUint(r.free, 10) + " floor=" + strconv.FormatUint(floor, 10) + " total=" + strconv.FormatUint(r.total, 10)
	switch {
	case !d.degraded && (r.free < floor || r.free-floor < need):
		what := "is below the floor of " + sizeText(floor)
		if r.free >= floor {
			what = "would fall below the floor of " + sizeText(floor) + " with an entry of " + sizeText(need)
		}
		msg := "free space on the filesystem of " + d.cfg.StateDir + " is " + sizeText(r.free) + ", which " + what +
			" (the larger of storage.floor_bytes and storage.floor_percent). Until it is back above the floor, " +
			"event entries keep their normalized fields and store only the size and the SHA-256 of the raw event"
		d.log.Printf("storage low: %s", msg)
		d.degraded = true
		d.append(findingDraft(detect.Finding{Rule: ruleStorageLow, Severity: detect.Critical, Message: msg, Evidence: evidence}))
	case d.degraded && need == 0 && r.free >= floor && r.free-floor >= floor/10:
		msg := "free space on the filesystem of " + d.cfg.StateDir + " is " + sizeText(r.free) + ", back above the floor of " + sizeText(floor) +
			"; event entries store their raw event again"
		d.log.Printf("storage recovered: %s", msg)
		d.degraded = false
		d.append(findingDraft(detect.Finding{Rule: ruleStorageRecovered, Severity: detect.Info, Message: msg, Evidence: evidence}))
	}
}

// entryOverhead is what an entry takes in the log besides its norm, raw
// and data: the hash, the MAC, the seq, the time and the link.
const entryOverhead = 400

// wrote counts an entry of the given draft as written, for the estimate
// of the free space.
func (d *Daemon) wrote(dr store.Draft) {
	d.written += uint64(len(dr.Norm)+len(dr.Raw)+len(dr.Data)) + entryOverhead //nolint:gosec // lengths are not negative
}

// estimatedFree is the last reading of the free space less what the daemon
// wrote since.
func (d *Daemon) estimatedFree() uint64 {
	if d.written >= d.lastFree {
		return 0
	}
	return d.lastFree - d.written
}

// checkSpaceFor makes sure of the free space before an event of size bytes
// is written. Most events cost nothing here: the space was read at most ten
// seconds ago, and the daemon knows what it wrote since. The space is read
// again when that estimate says the event no longer fits above the floor,
// which bounds what the daemon itself writes below the floor to about one
// event, and before any event of more than largeAppend bytes.
//
// The reading is waited for at most spaceWait: the hook is waiting for its
// ack. When none comes, later events do not wait again until one arrives,
// and an event the estimate has no room for puts the daemon into degraded
// mode on the estimate alone.
func (d *Daemon) checkSpaceFor(size int) {
	if d.degraded {
		return
	}
	need := uint64(size) //nolint:gosec // a length is not negative
	crossing := func() bool {
		if !d.spaceKnown {
			return false
		}
		floor, free := spaceFloor(d.cfg.Storage, d.lastTotal), d.estimatedFree()
		return free < floor || free-floor < need
	}
	if size <= largeAppend && !crossing() {
		return
	}
	// A reading that is waiting is older than the one asked for next, but
	// it may be the one that says the space is gone.
	select {
	case r := <-d.readings:
		d.applySpace(r, 0)
		if d.degraded || (size <= largeAppend && !crossing()) {
			return
		}
	default:
	}
	if !d.stalled {
		select {
		case d.askSpace <- struct{}{}:
		default:
		}
		limit := orDefault(d.spaceWait, spaceWait)
		t := time.NewTimer(limit)
		defer t.Stop()
		select {
		case r := <-d.readings:
			d.applySpace(r, need)
			return
		case <-t.C:
			d.stalled = true
			if ok, held := d.spaceErrs.allow(time.Now()); ok {
				d.log.Printf("free space of %s could not be read within %v; the storage floor is kept on an estimate until it can%s", d.cfg.StateDir, limit, heldNote(held))
			}
		}
	}
	if crossing() {
		d.degradeOnEstimate(need)
	}
}

// degradeOnEstimate enters degraded mode because the estimate of the free
// space has no room above the floor for an entry of need bytes, and the
// filesystem does not say otherwise.
func (d *Daemon) degradeOnEstimate(need uint64) {
	floor, free := spaceFloor(d.cfg.Storage, d.lastTotal), d.estimatedFree()
	msg := "free space on the filesystem of " + d.cfg.StateDir + " is estimated at " + sizeText(free) + ": the last reading, " + sizeText(d.lastFree) +
		", less the " + sizeText(d.written) + " the daemon wrote since. That leaves no room above the floor of " + sizeText(floor) +
		" for an entry of " + sizeText(need) + ", and the filesystem did not answer when asked. Until a reading says the space is back above the floor, " +
		"event entries keep their normalized fields and store only the size and the SHA-256 of the raw event"
	d.log.Printf("storage low: %s", msg)
	d.degraded = true
	d.append(findingDraft(detect.Finding{
		Rule: ruleStorageLow, Severity: detect.Critical, Message: msg,
		Evidence: "free=" + strconv.FormatUint(free, 10) + " floor=" + strconv.FormatUint(floor, 10) + " total=" + strconv.FormatUint(d.lastTotal, 10) + " estimated",
	}))
}

// sizeText is n bytes in the largest binary unit that leaves it at least 1.
func sizeText(n uint64) string {
	units := []string{"bytes", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"}
	if n < 1024 {
		return strconv.FormatUint(n, 10) + " bytes"
	}
	v, i := float64(n), 0
	for v >= 1024 && i < len(units)-1 {
		v /= 1024
		i++
	}
	return strconv.FormatFloat(v, 'f', 1, 64) + " " + units[i]
}
