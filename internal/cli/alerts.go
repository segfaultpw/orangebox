package cli

import "io"

// runAlerts is log restricted to entries with findings, at least low by
// default.
func runAlerts(args []string, stdout, stderr io.Writer) int {
	return listRows("alerts", args, stdout, stderr, "low")
}
