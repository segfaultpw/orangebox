package packaging

import "testing"

// defaultConfigFile is the configuration the installation puts in place on
// Linux.
const defaultConfigFile = "config.toml"

// linuxInstall is for the tests of make install and uninstall as they run
// on Linux, and of the Arch package, which use the tools of that system.
func linuxInstall(*testing.T) {}
