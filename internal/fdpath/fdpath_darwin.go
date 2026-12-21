package fdpath

import "strconv"

// Of is a path that opens what fd is open on.
//
// macOS has no /proc. /dev/fd reopens a file, but a name joined to the
// path of a directory is not looked up in that directory there, so the
// callers that join names to it need another way on macOS. That is not
// written yet.
func Of(fd int) string {
	return "/dev/fd/" + strconv.Itoa(fd)
}
