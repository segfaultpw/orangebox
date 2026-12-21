package daemon

import "golang.org/x/sys/unix"

// dupCloexec makes to a copy of the descriptor from that a child does not
// inherit.
func dupCloexec(from, to int) error {
	return unix.Dup3(from, to, unix.O_CLOEXEC)
}
