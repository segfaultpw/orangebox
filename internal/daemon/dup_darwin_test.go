package daemon

import "golang.org/x/sys/unix"

// dupCloexec makes to a copy of the descriptor from that a child does not
// inherit. macOS has no dup3, so the flag is set in a second step.
func dupCloexec(from, to int) error {
	if err := unix.Dup2(from, to); err != nil {
		return err
	}
	unix.CloseOnExec(to)
	return nil
}
