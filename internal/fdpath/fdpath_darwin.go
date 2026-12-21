package fdpath

import "strconv"

// Of is a path that opens what fd is open on.
//
// macOS has no /proc. /dev/fd reopens a file, but a name joined to the
// path of a directory is not looked up in that directory there, so it
// cannot stand for an open directory. Nothing on macOS uses it for one:
// root reads the state directory by its checked name instead (see
// stateDir.readPath in internal/cli).
func Of(fd int) string {
	return "/dev/fd/" + strconv.Itoa(fd)
}
