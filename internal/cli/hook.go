package cli

import (
	"flag"
	"io"
	"time"

	"github.com/segfaultpw/orangebox/internal/client"
	"github.com/segfaultpw/orangebox/internal/config"
)

// HookBudget covers reading stdin, connecting and waiting for the ack, a
// second try included. It is well below the 500 ms the harness sees because
// starting and exiting the process must fit inside that limit too, even on
// a loaded machine.
const HookBudget = 400 * time.Millisecond

const readChunk = 64 << 10

// Hook implements orangebox hook. It always returns 0 and writes nothing:
// whatever goes wrong, the harness and the model must not notice.
//
// It reads stdin up to the default message cap and never reads the config
// file, so it works whether or not the config is readable or valid; a
// daemon configured with a smaller cap stores the excess as truncated. An
// event too large for the daemon to read at once that is not acked in
// part of the budget goes again as a reduced copy, see client.SendEvent.
func Hook(args []string, stdin io.Reader) (code int) {
	deadline := time.Now().Add(HookBudget)
	defer func() {
		_ = recover()
		code = 0
	}()
	defaults := config.Default()
	fs := flag.NewFlagSet("hook", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	harness := fs.String("harness", "", "harness that sent the event")
	sock := fs.String("socket", defaults.IngestSocket(), "ingest socket")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		return 0
	}
	raw := readInput(stdin, defaults.MessageMaxBytes, deadline)
	if left := time.Until(deadline); left > 0 {
		_, _ = client.SendEvent(*sock, *harness, raw, left)
	}
	return 0
}

// readInput returns up to limit bytes of r, or what arrived by deadline when
// r does not reach EOF in time. The reading goroutine is abandoned at the
// deadline; the hook process exits right after.
func readInput(r io.Reader, limit int, deadline time.Time) []byte {
	if r == nil {
		return nil
	}
	chunks := make(chan []byte, 16)
	go func() {
		defer close(chunks)
		lr := io.LimitReader(r, int64(limit))
		for {
			buf := make([]byte, readChunk)
			n, err := lr.Read(buf)
			if n > 0 {
				chunks <- buf[:n]
			}
			if err != nil {
				return
			}
		}
	}()
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	var out []byte
	for {
		select {
		case c, ok := <-chunks:
			if !ok {
				return out
			}
			out = append(out, c...)
		case <-timer.C:
			return out
		}
	}
}
