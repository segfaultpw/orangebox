package daemon

import (
	"syscall"
	"unsafe"
)

// launchdSocket is launch_activate_socket(3): the descriptors of the
// socket launchd holds under that name in the job this process is.
//
// The function is called as golang.org/x/sys calls libc, through a
// trampoline in assembly, because the programs are built without cgo.
func launchdSocket(name string) ([]int, error) {
	cname, err := syscall.BytePtrFromString(name)
	if err != nil {
		return nil, err
	}
	var fds *int32
	var n uintptr
	r, _, _ := syscallSyscall(launchActivateSocketAddr,
		uintptr(unsafe.Pointer(cname)), uintptr(unsafe.Pointer(&fds)), uintptr(unsafe.Pointer(&n))) //nolint:gosec // the pointers outlive the call
	// It returns the error and does not set errno.
	if code := int32(r); code != 0 { //nolint:gosec // the function returns a C int
		return nil, syscall.Errno(code) //nolint:gosec // an errno is positive
	}
	// The array is the caller's to free. It is a few bytes, taken once in
	// the life of the daemon.
	var out []int
	for _, fd := range unsafe.Slice(fds, n) { //nolint:gosec // the array and its length are what the call gave
		out = append(out, int(fd))
	}
	return out, nil
}

var launchActivateSocketAddr uintptr

//go:cgo_import_dynamic daemon_launch_activate_socket launch_activate_socket "/usr/lib/libSystem.B.dylib"

//go:linkname syscallSyscall syscall.syscall
func syscallSyscall(fn, a1, a2, a3 uintptr) (r1, r2 uintptr, err syscall.Errno)
