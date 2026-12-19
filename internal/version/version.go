// Package version reports the version both binaries were built as.
package version

import "runtime/debug"

// stamped is set at link time with
// -ldflags "-X github.com/segfaultpw/orangebox/internal/version.stamped=v1.2.3".
var stamped string

// String returns the stamped version, else the module version the Go
// toolchain recorded from version control, else "devel".
func String() string {
	if stamped != "" {
		return stamped
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "devel"
}
