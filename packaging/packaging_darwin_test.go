package packaging

import "testing"

// defaultConfigFile is the configuration the installation puts in place on
// macOS: the same settings with the paths of that system.
const defaultConfigFile = "macos/config.toml"

// linuxInstall skips the tests of make install and uninstall as they run
// on Linux, and of the Arch package: they use GNU tools, and on macOS make
// runs the recipes of packaging/macos/install.mk, which have their own
// tests.
func linuxInstall(t *testing.T) {
	t.Helper()
	t.Skip("tests the installation on Linux; the macOS one is tested by the TestMac tests")
}
