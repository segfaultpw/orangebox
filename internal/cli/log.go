package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/segfaultpw/orangebox/internal/config"
	"github.com/segfaultpw/orangebox/internal/detect"
)

// common holds the flags every command that reads the log takes.
type common struct {
	dir, config string
}

func addCommon(fs *flag.FlagSet) *common {
	c := &common{}
	fs.StringVar(&c.dir, "dir", "", "log directory (default: state_dir from the configuration)")
	fs.StringVar(&c.config, "config", config.DefaultPath, "configuration file")
	return c
}

// load reads the configuration and settles the log directory.
func (c *common) load() (config.Config, string, error) {
	cfg, _, err := config.Load(c.config)
	if err != nil {
		var pe *fs.PathError
		if errors.As(err, &pe) {
			return config.Config{}, "", fmt.Errorf("cannot read configuration %s: %s", c.config, rootCause(err))
		}
		// The config package's own errors are one line that names the file.
		return config.Config{}, "", err
	}
	dir := c.dir
	if dir == "" {
		dir = cfg.StateDir
	}
	return cfg, dir, nil
}

// filterFlags are the flags that build a Filter.
type filterFlags struct {
	session, since, until, cwd, tool, grep, severity string
}

func addFilters(fs *flag.FlagSet, severity bool, severityDefault string) *filterFlags {
	ff := &filterFlags{}
	fs.StringVar(&ff.session, "session", "", "only sessions whose id starts with this")
	fs.StringVar(&ff.since, "since", "", "only entries from this time on: a duration such as 1h or 2d, or an RFC 3339 time")
	fs.StringVar(&ff.until, "until", "", "only entries up to this time: a duration such as 1h or 2d, or an RFC 3339 time")
	fs.StringVar(&ff.cwd, "cwd", "", "only entries whose working directory is this directory or below it")
	fs.StringVar(&ff.tool, "tool", "", "only calls of this tool, such as Bash")
	fs.StringVar(&ff.grep, "grep", "", "only entries with a string that matches this regular expression")
	if severity {
		fs.StringVar(&ff.severity, "severity", severityDefault, "only entries with a finding at least this severe: info, low, medium, high or critical")
	}
	return ff
}

func (ff *filterFlags) filter(now time.Time) (Filter, error) {
	f := Filter{Session: ff.session, Tool: ff.tool, Grep: ff.grep}
	var err error
	if ff.since != "" {
		if f.Since, err = parseTime(ff.since, now); err != nil {
			return Filter{}, fmt.Errorf("--since: %w", err)
		}
	}
	if ff.until != "" {
		if f.Until, err = parseTime(ff.until, now); err != nil {
			return Filter{}, fmt.Errorf("--until: %w", err)
		}
	}
	if ff.cwd != "" {
		if f.CWD, err = filepath.Abs(ff.cwd); err != nil {
			return Filter{}, fmt.Errorf("--cwd: %w", err)
		}
	}
	if ff.grep != "" {
		if _, err := regexp.Compile(ff.grep); err != nil {
			return Filter{}, fmt.Errorf("invalid --grep pattern %q", ff.grep)
		}
	}
	if ff.severity != "" {
		if f.MinSeverity, err = detect.ParseSeverity(strings.ToLower(ff.severity)); err != nil {
			return Filter{}, fmt.Errorf("--severity: %w", err)
		}
		f.HasSeverity = true
	}
	return f, nil
}

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("orangebox "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

// parseArgs parses flags placed before, between or after positional
// arguments, which flag.Parse alone stops at, and returns the positional
// ones.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return pos, nil
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

// usageStatus is the exit status for a flag error: 0 when help was asked
// for, otherwise bad.
func usageStatus(err error, bad int) int {
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	return bad
}

func runLog(args []string, stdout, stderr io.Writer) int {
	return listRows("log", args, stdout, stderr, "")
}

// listRows implements log and, with a default severity, alerts.
func listRows(name string, args []string, stdout, stderr io.Writer, severityDefault string) int {
	fs := newFlagSet(name, stderr)
	c := addCommon(fs)
	ff := addFilters(fs, true, severityDefault)
	asJSON := fs.Bool("json", false, "print one JSON object per entry, with its findings")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return usageStatus(err, 2)
	}
	if len(pos) > 0 {
		_, _ = fmt.Fprintf(stderr, "orangebox %s: unexpected argument %q\n", name, pos[0])
		return 2
	}
	f, err := ff.filter(time.Now())
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "orangebox %s: %v\n", name, err)
		return 2
	}
	_, dir, err := c.load()
	if err != nil {
		return fail(stderr, "%v", err)
	}
	out := bufio.NewWriter(stdout)
	fm := newFormatter(out, stdout)
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)
	for row, err := range Query(dir, f) {
		if err != nil {
			if recoverable(err) {
				warnEntry(stderr, err)
				continue
			}
			_ = out.Flush()
			return failRead(stderr, dir, err)
		}
		if *asJSON {
			err = writeJSONRow(enc, row)
		} else {
			err = fm.row(row)
		}
		if err != nil {
			return fail(stderr, "write output: %s", rootCause(err))
		}
	}
	if err := out.Flush(); err != nil {
		return fail(stderr, "write output: %s", rootCause(err))
	}
	return 0
}
