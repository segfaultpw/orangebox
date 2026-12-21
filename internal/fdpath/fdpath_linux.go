package fdpath

import "strconv"

// Of is a path that opens what fd is open on. For a directory, a name
// joined to it is looked up in that directory.
func Of(fd int) string {
	return "/proc/self/fd/" + strconv.Itoa(fd)
}
