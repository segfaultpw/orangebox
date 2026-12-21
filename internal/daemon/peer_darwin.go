package daemon

import (
	"os"

	"golang.org/x/sys/unix"

	"github.com/segfaultpw/orangebox/internal/entry"
)

// peerOf is the process at the other end of the connected Unix socket fd.
// macOS gives the user and its groups in one option and the process in
// another; the first group is the effective one.
func peerOf(fd int) (*entry.Peer, error) {
	cred, err := unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	if err != nil {
		return nil, os.NewSyscallError("getsockopt LOCAL_PEERCRED", err)
	}
	pid, err := unix.GetsockoptInt(fd, unix.SOL_LOCAL, unix.LOCAL_PEERPID)
	if err != nil {
		return nil, os.NewSyscallError("getsockopt LOCAL_PEERPID", err)
	}
	peer := &entry.Peer{UID: cred.Uid, PID: int32(pid)} //nolint:gosec // a process id fits
	if cred.Ngroups > 0 {
		peer.GID = cred.Groups[0]
	}
	return peer, nil
}
