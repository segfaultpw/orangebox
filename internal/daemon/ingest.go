package daemon

import (
	"errors"
	"io"
	"net"
	"os"
	"strconv"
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
		d.conns.Add(1)
		go func() {
			defer d.conns.Done()
			d.handle(c)
		}()
	}
}

// serveAlerts accepts and closes subscriber connections; findings are not
// streamed yet, and an unaccepted connection would leave a subscriber
// waiting forever.
func (d *Daemon) serveAlerts(l *net.UnixListener) {
	defer d.conns.Done()
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			d.log.Printf("accept on alerts socket: %v", err)
			time.Sleep(acceptBackoff)
			continue
		}
		_ = c.Close()
	}
}

func (d *Daemon) handle(c *net.UnixConn) {
	defer func() { _ = c.Close() }()
	peer, err := peerCred(c)
	if err != nil {
		d.log.Printf("peer credentials: %v", err)
	}
	if err := c.SetReadDeadline(time.Now().Add(readTimeout)); err != nil {
		d.log.Printf("set read deadline: %v", err)
	}
	limit := d.msgMax.Load()
	msg, err := io.ReadAll(io.LimitReader(c, limit+1))
	if err != nil {
		d.log.Printf("read from pid %s: %v", pidOf(peer), err)
	}
	// A connection that sends nothing carries no event, only the fact that
	// someone connected, such as a reachability probe; it is acked so the
	// caller does not wait, and storing it would only add noise.
	if len(msg) > 0 {
		r := &request{peer: peer, msg: msg, done: make(chan struct{})}
		if int64(len(msg)) > limit {
			r.msg, r.cut = msg[:limit], true
		}
		// The pipeline serves d.reqs until every handler has returned, so
		// neither of these can block past shutdown.
		d.reqs <- r
		<-r.done
	}
	if err := c.SetDeadline(time.Now().Add(ackTimeout)); err != nil {
		d.log.Printf("set deadline: %v", err)
	}
	_, _ = c.Write([]byte{client.Ack})
	if int64(len(msg)) > limit {
		// Closing with unread input resets the connection, and the client
		// may still be writing the part past the cap; reading it to the end
		// lets the client get the ack and a clean close.
		_, _ = io.Copy(io.Discard, c)
	}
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
