package daemon

import (
	"os"

	"golang.org/x/sys/unix"

	"github.com/segfaultpw/orangebox/internal/entry"
)

// peerOf is the process at the other end of the connected Unix socket fd,
// as the kernel recorded it when the connection was made.
func peerOf(fd int) (*entry.Peer, error) {
	cred, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return nil, os.NewSyscallError("getsockopt SO_PEERCRED", err)
	}
	return &entry.Peer{UID: cred.Uid, GID: cred.Gid, PID: cred.Pid}, nil
}
