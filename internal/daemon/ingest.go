package daemon

import (
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/segfaultpw/orangebox/internal/client"
	"github.com/segfaultpw/orangebox/internal/entry"
)

const (
	// readTimeout bounds how long a client may take to send its message.
	// The hook gives up after 500 ms, so a slower sender is not a hook, but
	// what it sent is still stored.
	readTimeout   = 2 * time.Second
	ackTimeout    = time.Second
	acceptBackoff = 50 * time.Millisecond
	// smallMessage is the size up to which a message is served ahead of
	// larger ones, and smallPerLarge how many of them at most while a larger
	// one waits. A hook's event is small; a message of megabytes takes the
	// one writer tens of milliseconds, and a queue of them must not make
	// every hook give up.
	smallMessage  = 64 << 10
	smallPerLarge = 8
	// inflightBytes is the budget of one uid for the bytes of its messages
	// that are in memory, beyond the first smallMessage bytes of each.
	inflightBytes = 64 << 20
)

// request is one message read from the ingest socket.
type request struct {
	peer *entry.Peer
	msg  []byte
	// cut is set when the message was longer than MessageMaxBytes and msg
	// holds only the first MessageMaxBytes bytes.
	cut  bool
	done chan struct{}
}

// serveIngest accepts connections until l is closed. It is counted in
// d.conns, so every handler it starts is counted before drain can see zero.
//
// The cap of connections of one uid is kept here, before anything is read
// and before the connection gets a goroutine or a buffer, see connCap.
func (d *Daemon) serveIngest(l *net.UnixListener) {
	defer d.conns.Done()
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			d.log.Printf("accept on ingest socket: %v", err)
			time.Sleep(acceptBackoff)
			continue
		}
		// The uid is the kernel's word for who connected, never the
		// message's.
		peer, perr := d.peerOf(c)
		limit := int(d.maxConns.Load())
		ic, evict := d.ingest.admit(peerKey(peer), limit, c)
		if evict != nil {
			// Its handler is reading; the close ends that read.
			_ = evict.c.Close()
		}
		if ic == nil || evict != nil {
			if ic == nil {
				_ = c.Close()
			}
			d.ingest.note(peer, limit, evict != nil)
			select {
			case d.poke <- struct{}{}:
			default:
			}
		}
		if ic == nil {
			continue
		}
		d.conns.Add(1)
		go func() {
			defer d.conns.Done()
			defer d.ingest.release(ic)
			if perr != nil {
				d.log.Printf("peer credentials: %v", perr)
			}
			d.handle(ic, peer)
		}()
	}
}

func (d *Daemon) handle(ic *ingestConn, peer *entry.Peer) {
	c := ic.c
	defer func() { _ = c.Close() }()
	deadline := time.Now().Add(orDefault(d.readTimeout, readTimeout))
	if err := c.SetReadDeadline(deadline); err != nil {
		d.log.Printf("set read deadline: %v", err)
	}
	limit := d.msgMax.Load()
	m := d.readMessage(ic, limit, deadline)
	// The bytes of a large message count against its uid until the entry
	// is written, or the message is given up.
	defer d.inflight.release(ic.key, m.charged)
	switch {
	case m.starved:
		// Counted before the close, so that a sender that sees it finds
		// the count on record.
		d.ingest.noteStarved(peer, d.inflight.limit)
		select {
		case d.poke <- struct{}{}:
		default:
		}
		return
	case m.whole:
		// From here the connection is not evicted. One that was evicted
		// while it was read is dropped: its sender got no ack.
		if !d.ingest.deliver(ic) {
			return
		}
	case d.ingest.isEvicted(ic):
		return
	default:
		// A uid that holds its cap of silent connections gets here many
		// times a second.
		if ok, held := d.readErrs.allow(time.Now()); ok {
			d.log.Printf("read from pid %s: %v%s", pidOf(peer), m.err, heldNote(held))
		}
	}
	// A connection that sends nothing carries no event, only the fact that
	// someone connected, such as a reachability probe; it is acked so the
	// caller does not wait, and storing it would only add noise.
	if len(m.msg) > 0 {
		r := &request{peer: peer, msg: m.msg, done: make(chan struct{})}
		if int64(len(m.msg)) > limit {
			r.msg, r.cut = m.msg[:limit], true
		}
		// Small messages have a queue of their own, which the pipeline
		// serves first, see serveAhead. It serves both until every handler
		// has returned, so neither of these can block past shutdown.
		ch := d.reqs
		if len(r.msg) > smallMessage {
			ch = d.reqsLarge
		}
		// What a sender left before it stalled is recorded once, but it
		// does not hold its slot for that: until the pipeline takes it, the
		// connection can still be evicted for one with a whole message.
		select {
		case ch <- r:
		case <-ic.evictable(m.whole):
			return
		}
		<-r.done
	}
	if err := c.SetDeadline(time.Now().Add(ackTimeout)); err != nil {
		d.log.Printf("set deadline: %v", err)
	}
	_, _ = c.Write([]byte{client.Ack})
	if int64(len(m.msg)) > limit {
		// Closing with unread input resets the connection, and the client
		// may still be writing the part past the cap; reading it to the end
		// lets the client get the ack and a clean close.
		_, _ = io.Copy(io.Discard, c)
	}
}

// message is what readMessage got from a connection.
type message struct {
	msg []byte
	// whole says the sender finished: it closed its side, or sent as much
	// as a message may hold. Otherwise err is why the read ended.
	whole bool
	err   error
	// starved says the read was given up because the uid's budget of
	// message bytes in flight had no room for it in time.
	starved bool
	// charged is what msg holds of that budget.
	charged int64
}

const (
	// firstRead is the buffer a connection starts with, and readGrowth the
	// factor it grows by: few steps, so that little is copied, and never
	// more than the largest message at the end.
	firstRead  = 4 << 10
	readGrowth = 4
)

// readMessage reads the message of ic, at most limit+1 bytes, until its
// sender is done or deadline passes.
//
// The buffer grows in steps. Before it grows past smallMessage the reader
// takes room for the largest message from its uid's budget of message
// bytes in flight: one that gets none does not allocate and does not read,
// and waits for room until its deadline. It asks once and while it holds
// nothing, so readers cannot starve each other with half of what each
// needs. When the message is in, what it did not use goes back. A hook's
// event stays below smallMessage and never waits. The buffer is the
// message, with no second copy.
func (d *Daemon) readMessage(ic *ingestConn, limit int64, deadline time.Time) message {
	var m message
	buf := make([]byte, 0, min(firstRead, limit+1))
	for {
		if len(buf) == cap(buf) {
			if int64(cap(buf)) > limit {
				m.whole = true
				break
			}
			grown := min(int64(cap(buf))*readGrowth, limit+1)
			if int64(cap(buf)) < smallMessage {
				grown = min(grown, smallMessage)
			}
			if reserve := limit + 1 - smallMessage; grown > smallMessage && m.charged == 0 && reserve > 0 {
				if !d.inflight.acquire(ic.key, reserve, deadline, ic.gone) {
					m.starved = !d.ingest.isEvicted(ic)
					break
				}
				m.charged = reserve
				// The sender was not read while it waited, so its time to
				// send starts again.
				if err := ic.c.SetReadDeadline(time.Now().Add(orDefault(d.readTimeout, readTimeout))); err != nil {
					d.log.Printf("set read deadline: %v", err)
				}
			}
			next := make([]byte, len(buf), grown)
			copy(next, buf)
			buf = next
		}
		n, err := ic.c.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if err != nil {
			m.whole, m.err = errors.Is(err, io.EOF), err
			break
		}
	}
	if m.charged > 0 {
		used := max(int64(cap(buf))-smallMessage, 0)
		d.inflight.release(ic.key, m.charged-used)
		m.charged = used
	}
	m.msg = buf
	return m
}

// byteBudget bounds, for each uid, the bytes of large messages that are in
// memory at once: being read, or read and waiting for the one writer.
// Without it the cap of connections times the largest message is what one
// uid can make the daemon hold.
type byteBudget struct {
	limit int64

	mu   sync.Mutex
	used map[uint64]int64
	// freed is closed, and replaced, whenever bytes are given back.
	freed chan struct{}
}

func newByteBudget(limit int64) *byteBudget {
	return &byteBudget{limit: limit, used: map[uint64]int64{}, freed: make(chan struct{})}
}

// acquire takes n bytes of the budget of the uid key, waiting for room
// until deadline or until gone is closed. A uid that holds nothing always
// gets what it asks for, so that one message larger than the budget is
// still read.
func (b *byteBudget) acquire(key uint64, n int64, deadline time.Time, gone <-chan struct{}) bool {
	var timer *time.Timer
	for {
		b.mu.Lock()
		if used := b.used[key]; used == 0 || used+n <= b.limit {
			b.used[key] += n
			b.mu.Unlock()
			if timer != nil {
				timer.Stop()
			}
			return true
		}
		freed := b.freed
		b.mu.Unlock()
		if timer == nil {
			timer = time.NewTimer(time.Until(deadline))
			defer timer.Stop()
		}
		select {
		case <-freed:
		case <-timer.C:
			return false
		case <-gone:
			return false
		}
	}
}

// release gives n bytes back.
func (b *byteBudget) release(key uint64, n int64) {
	if n == 0 {
		return
	}
	b.mu.Lock()
	if b.used[key] -= n; b.used[key] <= 0 {
		delete(b.used, key)
	}
	close(b.freed)
	b.freed = make(chan struct{})
	b.mu.Unlock()
}

// usedBy is the bytes the uid key holds.
func (b *byteBudget) usedBy(key uint64) int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used[key]
}

func peerCred(c *net.UnixConn) (*entry.Peer, error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return nil, err
	}
	var (
		cred *syscall.Ucred
		cerr error
	)
	if err := rc.Control(func(fd uintptr) {
		cred, cerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED) //nolint:gosec // descriptors fit in an int
	}); err != nil {
		return nil, err
	}
	if cerr != nil {
		return nil, os.NewSyscallError("getsockopt SO_PEERCRED", cerr)
	}
	return &entry.Peer{UID: cred.Uid, GID: cred.Gid, PID: cred.Pid}, nil
}

func pidOf(p *entry.Peer) string {
	if p == nil {
		return "unknown"
	}
	return strconv.FormatInt(int64(p.PID), 10)
}
