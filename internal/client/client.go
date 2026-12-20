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
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	msg := Envelope(harness, raw)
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
