// Package client sends one hook event to the daemon's ingest socket and
// waits for the daemon to confirm it is on record.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"
	"time"
)

// Ack is the byte the daemon sends once the event is in the log.
const Ack byte = 0x06

// Envelope returns the wire message for raw. raw is placed in the envelope
// byte for byte, valid JSON or not, so the daemon stores what the harness
// sent even when it cannot parse it.
func Envelope(harness string, raw []byte) []byte {
	name, _ := json.Marshal(harness) // a string always encodes
	buf := bytes.NewBuffer(make([]byte, 0, len(raw)+len(name)+32))
	buf.WriteString(`{"v":1,"harness":`)
	buf.Write(name)
	buf.WriteString(`,"event":`)
	buf.Write(raw)
	buf.WriteByte('}')
	return buf.Bytes()
}

// errNoAck is the daemon closing the connection without an answer.
var errNoAck = errors.New("client: daemon closed the connection without an ack")

// Send delivers raw to the ingest socket at sock and waits for the ack. The
// whole exchange, connect included, finishes within budget.
//
// The daemon closes a connection without an answer when it makes room for a
// newer one of the same uid, or has none: an event sent on it may not be
// recorded. It is then sent once more, in what is left of the budget.
func Send(sock string, harness string, raw []byte, budget time.Duration) error {
	return sendMessage(sock, Envelope(harness, raw), budget)
}

// FullTry is the most time SendEvent offers an event whole when the
// daemon needs its sender's budget of large message bytes to read it.
const FullTry = 250 * time.Millisecond

// SendEvent delivers raw as Send does, within budget, and makes sure that
// a large event is not lost to a flood of large messages.
//
// The daemon reads a message below SmallMessage at once. A larger one
// needs room in its sender's budget of large message bytes, which large
// messages of the same uid can hold for seconds. Such an event is offered
// whole for five eighths of the budget, at most FullTry, Send's second try
// included. If it is not acked by then, a reduced copy of it, see Reduce,
// is sent in what is left. reduced says the copy was sent. When the whole
// event was written after all and only its ack came late, the log holds
// both, and the copy's marker gives the hash of the whole.
//
// Reducing reads the event's structure, and an event built for it (tens
// of thousands of nested containers) can take longer than the budget. The
// head of the event's text is therefore made first, which takes time by
// size alone, and is what goes when the reduced copy is not there by half
// of what is left; it also stands in when reducing panics. An event of
// which nothing is recorded is the one outcome to avoid.
func SendEvent(sock, harness string, raw []byte, budget time.Duration) (reduced bool, err error) {
	msg := Envelope(harness, raw)
	if len(msg) < SmallMessage {
		return false, sendMessage(sock, msg, budget)
	}
	start := time.Now()
	try := min(FullTry, budget*5/8)
	copied, head := make(chan []byte, 1), make(chan []byte, 1)
	reducer := reduce
	go func() {
		defer func() { _ = recover() }()
		reason := fmt.Sprintf("the daemon did not acknowledge the whole event within %s", try.Round(time.Millisecond))
		head <- Envelope(harness, ReduceHead(harness, raw, ReducedMax, reason+"; reducing it took too long or failed, so this is the head of its text"))
		copied <- Envelope(harness, reducer(harness, raw, ReducedMax, reason))
	}()
	if err = sendMessage(sock, msg, try); err == nil {
		return false, nil
	}
	left := budget - time.Since(start)
	if left <= 0 {
		return false, err
	}
	var small []byte
	select {
	case small = <-copied:
	case <-time.After(left / 2):
		select {
		case small = <-copied:
		case small = <-head:
		default:
			return false, err
		}
	}
	return true, sendMessage(sock, small, budget-time.Since(start))
}

// reduce is Reduce, replaced in tests.
var reduce = Reduce

// SendHead delivers, in place of an event the hook could not read whole,
// the head of what it read with a marker that gives reason. The bytes read
// are not the event, so they are not sent as one: cut JSON is no envelope,
// and the daemon would store it without its harness.
func SendHead(sock, harness string, raw []byte, reason string, budget time.Duration) error {
	return sendMessage(sock, Envelope(harness, ReduceHead(harness, raw, ReducedMax, reason)), budget)
}

func sendMessage(sock string, msg []byte, budget time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	err := sendOnce(ctx, sock, msg)
	if closedUnanswered(err) && ctx.Err() == nil {
		err = sendOnce(ctx, sock, msg)
	}
	return err
}

// closedUnanswered reports whether err is the daemon closing the
// connection before it acked: seen as the end of the stream, or as a reset
// or a broken pipe when it closed with the message still unread.
func closedUnanswered(err error) bool {
	return errors.Is(err, errNoAck) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE)
}

func sendOnce(ctx context.Context, sock string, msg []byte) error {
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", sock)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return fmt.Errorf("client: %s is not a unix socket connection", sock)
	}
	if deadline, ok := ctx.Deadline(); ok {
		if err := uc.SetDeadline(deadline); err != nil {
			return err
		}
	}
	if _, err := uc.Write(msg); err != nil {
		return err
	}
	if err := uc.CloseWrite(); err != nil {
		return err
	}
	var ack [1]byte
	if _, err := io.ReadFull(uc, ack[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return errNoAck
		}
		return err
	}
	if ack[0] != Ack {
		return fmt.Errorf("client: unexpected reply byte %#x", ack[0])
	}
	return nil
}
