package cli

import "github.com/segfaultpw/orangebox/internal/config"

// platformChecks are the lines of status that only this system has. On
// Linux a package installs the files where only root writes, and Claude
// Code has no managed-preferences source there.
func platformChecks(config.Config) []check { return nil }
