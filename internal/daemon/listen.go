package daemon

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	ingestName = "ingest"
	alertsName = "alerts"
	// sdListenFDsStart is the first descriptor systemd passes, as in
	// sd_listen_fds(3).
	sdListenFDsStart = 3
	ingestMode       = 0o666
	alertsMode       = 0o660
	probeTimeout     = 200 * time.Millisecond
)

type listeners struct {
	ingest, alerts *net.UnixListener
}

func (ls listeners) close() {
	for _, l := range []*net.UnixListener{ls.ingest, ls.alerts} {
		if l != nil {
			_ = l.Close()
		}
	}
}

// listen takes the sockets systemd or launchd holds for the daemon and
// creates under RunDir any they do not.
func (d *Daemon) listen() (listeners, error) {
	passed, err := systemdListeners(os.Getenv, os.Getpid(), sdListenFDsStart)
	for _, k := range []string{"LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"} {
		_ = os.Unsetenv(k)
	}
	if err != nil {
		return listeners{}, err
	}
	if len(passed) == 0 {
		if passed, err = launchdListeners(launchdSocket); err != nil {
			return listeners{}, err
		}
	}
	ls := listeners{ingest: passed[ingestName], alerts: passed[alertsName]}
	if ls.ingest != nil && ls.alerts != nil {
		return ls, nil
	}
	if err := os.MkdirAll(d.cfg.RunDir, 0o755); err != nil { //nolint:gosec // sockets in it must be reachable by every user
		ls.close()
		return listeners{}, fmt.Errorf("create run directory: %w", err)
	}
	if ls.ingest == nil {
		if ls.ingest, err = createSocket(d.cfg.IngestSocket(), ingestMode); err != nil {
			ls.close()
			return listeners{}, err
		}
	}
	if ls.alerts == nil {
		if ls.alerts, err = createSocket(d.cfg.AlertsSocket(), alertsMode); err != nil {
			ls.close()
			return listeners{}, err
		}
	}
	return ls, nil
}

// systemdListeners returns the listening sockets passed by systemd socket
// activation, keyed by their FileDescriptorName. It returns none when the
// variables are absent or meant for another process. getenv and first are
// parameters so tests can pass descriptors without systemd.
func systemdListeners(getenv func(string) string, pid, first int) (map[string]*net.UnixListener, error) {
	if getenv("LISTEN_PID") != strconv.Itoa(pid) {
		return nil, nil
	}
	n, err := strconv.Atoi(getenv("LISTEN_FDS"))
	if err != nil || n < 0 {
		return nil, fmt.Errorf("invalid LISTEN_FDS %q", getenv("LISTEN_FDS"))
	}
	if n == 0 {
		return nil, nil
	}
	names := strings.Split(getenv("LISTEN_FDNAMES"), ":")
	if len(names) != n {
		return nil, fmt.Errorf("LISTEN_FDNAMES %q does not name %d sockets", getenv("LISTEN_FDNAMES"), n)
	}
	seen := map[string]bool{}
	for _, name := range names {
		if name != ingestName && name != alertsName {
			return nil, fmt.Errorf("unexpected socket name %q from systemd, want %q or %q", name, ingestName, alertsName)
		}
		if seen[name] {
			return nil, fmt.Errorf("systemd passed socket %q twice", name)
		}
		seen[name] = true
	}
	out := map[string]*net.UnixListener{}
	for i, name := range names {
		l, err := passedSocket(first+i, name)
		if err != nil {
			closeAll(out)
			return nil, fmt.Errorf("socket %q from systemd: %w", name, err)
		}
		out[name] = l
	}
	return out, nil
}

// launchdListeners returns the listening sockets launchd holds for the
// job this process is, by the names the job gives them. It returns none
// when launchd did not start the process, or started it from a job that
// has no such sockets. get is launchdSocket, a parameter for the tests.
func launchdListeners(get func(name string) ([]int, error)) (map[string]*net.UnixListener, error) {
	out := map[string]*net.UnixListener{}
	for _, name := range []string{ingestName, alertsName} {
		fds, err := get(name)
		switch {
		case errors.Is(err, syscall.ESRCH) || errors.Is(err, syscall.ENOENT) || err == nil && len(fds) == 0:
			continue
		case err == nil && len(fds) > 1:
			for _, fd := range fds {
				_ = syscall.Close(fd)
			}
			err = fmt.Errorf("%d descriptors, want one", len(fds))
		}
		var l *net.UnixListener
		if err == nil {
			l, err = passedSocket(fds[0], name)
		}
		if err != nil {
			closeAll(out)
			return nil, fmt.Errorf("socket %q from launchd: %w", name, err)
		}
		out[name] = l
	}
	return out, nil
}

// passedSocket takes over the descriptor of a listening unix socket.
func passedSocket(fd int, name string) (*net.UnixListener, error) {
	syscall.CloseOnExec(fd)
	f := os.NewFile(uintptr(fd), name) //nolint:gosec // fd is a small non-negative descriptor number
	l, err := net.FileListener(f)
	_ = f.Close()
	if err != nil {
		return nil, err
	}
	ul, ok := l.(*net.UnixListener)
	if !ok {
		_ = l.Close()
		return nil, errors.New("not a unix stream socket")
	}
	return ul, nil
}

func closeAll(m map[string]*net.UnixListener) {
	for _, l := range m {
		_ = l.Close()
	}
}

// createSocket listens on path and sets its mode. A socket file left by a
// crashed daemon is replaced; a live one, or a file that is not a socket, is
// an error.
func createSocket(path string, mode os.FileMode) (*net.UnixListener, error) {
	fi, err := os.Lstat(path)
	switch {
	case err == nil && fi.Mode()&fs.ModeSocket == 0:
		return nil, fmt.Errorf("%s exists and is not a socket", path)
	case err == nil:
		if live(path) {
			return nil, fmt.Errorf("another daemon is already listening on %s", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("remove stale socket: %w", err)
		}
	case !errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}
	var lc net.ListenConfig
	l, err := lc.Listen(context.Background(), "unix", path)
	if err != nil {
		return nil, err
	}
	ul, ok := l.(*net.UnixListener)
	if !ok {
		_ = l.Close()
		return nil, fmt.Errorf("%s: not a unix listener", path)
	}
	// The umask applied at bind time may be narrower than the mode clients
	// need.
	if err := os.Chmod(path, mode); err != nil {
		_ = ul.Close()
		return nil, fmt.Errorf("chmod %s: %w", path, err)
	}
	return ul, nil
}

func live(path string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()
	var dl net.Dialer
	c, err := dl.DialContext(ctx, "unix", path)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}
