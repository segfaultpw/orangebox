package cli

import (
	"fmt"
	"io"
	"os/exec"
	"strings"

	"github.com/segfaultpw/orangebox/internal/harness"
)

// harnessRoot is the directory the harnesses' system files are read below
// by status, and lookPath finds a harness's program; tests replace both.
var (
	harnessRoot = ""
	lookPath    = exec.LookPath
)

const harnessUsage = `usage: orangebox harness list
       orangebox harness install [<name>...] [--root <dir>] [--bin <path>]
       orangebox harness remove  [<name>...] [--root <dir>]

names: %s
install without a name takes every harness whose program is in PATH;
remove without a name takes every harness that has the hooks.
`

func runHarness(args []string, sys System, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintf(stderr, harnessUsage, strings.Join(harness.Names(), ", "))
		return 2
	}
	switch args[0] {
	case "-h", "-help", "--help", "help":
		_, _ = fmt.Fprintf(stdout, harnessUsage, strings.Join(harness.Names(), ", "))
		return 0
	}
	fs := newFlagSet("harness "+args[0], stderr)
	root := fs.String("root", "", "directory the system files are below, for staging a package")
	bin := fs.String("bin", harness.DefaultBin, "path of the orangebox program the hooks run")
	names, err := parseArgs(fs, args[1:])
	if err != nil {
		return usageStatus(err, 2)
	}
	var chosen []harness.Harness
	for _, name := range names {
		h, ok := harness.Lookup(name)
		if !ok {
			_, _ = fmt.Fprintf(stderr, "orangebox harness: unknown harness %q; the names are %s\n", clean(name), strings.Join(harness.Names(), ", "))
			return 2
		}
		chosen = append(chosen, h)
	}
	switch args[0] {
	case "list":
		if len(names) > 0 {
			_, _ = fmt.Fprintf(stderr, "orangebox harness list: unexpected argument %q\n", clean(names[0]))
			return 2
		}
		return harnessList(*root, stdout)
	case "install", "remove":
		// A staging directory is the caller's own; the running system's
		// files are root's.
		if *root == "" && sys.Geteuid() != 0 {
			_, _ = fmt.Fprintf(stderr, "orangebox harness %s must run as root: sudo orangebox harness %s\n", args[0], args[0])
			return 1
		}
		if args[0] == "install" {
			return harnessInstall(chosen, *root, *bin, stdout, stderr)
		}
		return harnessRemove(chosen, *root, stdout, stderr)
	}
	_, _ = fmt.Fprintf(stderr, "orangebox harness: unknown command %q\n", clean(args[0]))
	_, _ = fmt.Fprintf(stderr, harnessUsage, strings.Join(harness.Names(), ", "))
	return 2
}

func harnessList(root string, stdout io.Writer) int {
	for _, h := range harness.All() {
		program := "not in PATH"
		if p, err := lookPath(h.Program); err == nil {
			program = p
		}
		_, _ = fmt.Fprintf(stdout, "%-12s %-24s %s\n", h.Name, program, harnessState(h, root))
	}
	return 0
}

// harnessState is one line on the hooks of h.
func harnessState(h harness.Harness, root string) string {
	st, err := h.State(root)
	path := h.Path(root)
	switch {
	case err != nil:
		return rootCause(err)
	case !st.Exists || st.Registered == 0:
		return "not recorded: " + path + " does not run orangebox"
	case len(st.Missing) > 0:
		return fmt.Sprintf("%s runs orangebox on %d of %d hook events; these are not recorded: %s",
			path, st.Registered, len(h.Events), strings.Join(st.Missing, ", "))
	case len(st.Problems) > 0:
		return strings.Join(st.Problems, "; ")
	}
	return fmt.Sprintf("%s runs orangebox on all %d hook events", path, len(h.Events))
}

func harnessInstall(chosen []harness.Harness, root, bin string, stdout, stderr io.Writer) int {
	if len(chosen) == 0 {
		for _, h := range harness.All() {
			if _, err := lookPath(h.Program); err == nil && !h.Packaged {
				chosen = append(chosen, h)
			}
		}
		if len(chosen) == 0 {
			// sudo resets PATH, so a harness installed in a user's home is
			// not found from here.
			_, _ = fmt.Fprintf(stdout, "No other harness was found in PATH. To record one that is installed elsewhere, name it:\n"+
				"  sudo orangebox harness install <name>   (%s)\n", strings.Join(otherNames(), ", "))
			return 0
		}
	}
	code := 0
	for _, h := range chosen {
		if h.Packaged {
			_, _ = fmt.Fprintf(stdout, "%s: its hooks come with the orangebox package, in %s\n", h.Name, h.File)
			continue
		}
		notes, err := h.Install(root, bin)
		for _, n := range notes {
			_, _ = fmt.Fprintf(stdout, "%s: %s\n", h.Name, n)
		}
		if err != nil {
			code = fail(stderr, "%s: %s", h.Name, plainError(err))
		}
	}
	if code == 0 {
		_, _ = io.WriteString(stdout, "Sessions that are already running keep the hooks they started with; new sessions are recorded.\n")
	}
	return code
}

func harnessRemove(chosen []harness.Harness, root string, stdout, stderr io.Writer) int {
	all := len(chosen) == 0
	if all {
		for _, h := range harness.All() {
			if !h.Packaged {
				chosen = append(chosen, h)
			}
		}
	}
	code := 0
	for _, h := range chosen {
		if h.Packaged {
			_, _ = fmt.Fprintf(stdout, "%s: its hooks come with the orangebox package, in %s; removing the package removes them\n", h.Name, h.File)
			continue
		}
		removed, err := h.Remove(root)
		switch {
		case err != nil:
			code = fail(stderr, "%s: %s", h.Name, plainError(err))
		case removed:
			_, _ = fmt.Fprintf(stdout, "%s: the orangebox hooks were taken out of %s\n", h.Name, h.Path(root))
		case !all:
			_, _ = fmt.Fprintf(stdout, "%s: %s holds no orangebox hooks\n", h.Name, h.Path(root))
		}
	}
	return code
}

func otherNames() []string {
	var names []string
	for _, h := range harness.All() {
		if !h.Packaged {
			names = append(names, h.Name)
		}
	}
	return names
}

// checkHarnesses is one status line for each harness other than Claude
// Code that is recorded, or is installed and is not: an agent that runs
// unrecorded on a machine with a recorder is what status is there to say.
// The second is a note: whether to record it is the user's choice.
// A harness that is neither installed nor registered has no line.
func checkHarnesses() []check {
	var checks []check
	for _, h := range harness.All() {
		if h.Packaged {
			continue
		}
		st, err := h.State(harnessRoot)
		_, lookErr := lookPath(h.Program)
		registered := err != nil || (st.Exists && st.Registered > 0)
		switch {
		case registered:
			checks = append(checks, check{name: h.Name, ok: err == nil && st.OK(), text: harnessState(h, harnessRoot)})
		case lookErr == nil:
			checks = append(checks, check{name: h.Name, note: true, text: fmt.Sprintf(
				"%s is installed and not recorded; to record it: sudo orangebox harness install %s", h.Title, h.Name)})
		}
	}
	return checks
}
