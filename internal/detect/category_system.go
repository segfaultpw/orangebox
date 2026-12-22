package detect

import (
	"path"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
)

// system applies the destructive, privilege, persistence and oversight
// rules that depend on the command rather than on the files it names.
func (cs *catState) system(v *view) {
	rs := cs.rs
	switch b := v.base; {
	case b == "rm":
		cs.rm(v)
	case b == "mv":
		_, ops := scanArgs(v.args, copySpec)
		for _, o := range ops[:max(len(ops)-1, 0)] {
			if what, ok := deleteTarget(o, cs.resolve(o)); ok {
				rs.add(ruleDestructiveDelete, Critical, "move of "+what, v.evidence())
			}
		}
	case b == "find":
		cs.findDelete(v)
	case strings.HasPrefix(b, "mkfs") || b == "mke2fs" || b == "blkdiscard" || b == "shred":
		_, ops := scanArgs(v.args, optSpec{short: "tsnoLb", long: set("--iterations", "--size", "--offset", "--length", "--type")})
		if strings.HasPrefix(b, "mkfs") || b == "mke2fs" {
			ops = ops[max(len(ops)-1, 0):]
		}
		for _, o := range ops {
			cs.disk(v, o, b+" erases the device "+o)
		}
	case b == "wipefs":
		opts, ops := scanArgs(v.args, optSpec{short: "otp", long: set("--offset", "--types", "--backup")})
		if hasOpt(opts, "-a", "--all", "-o", "--offset") && !hasOpt(opts, "-n", "--no-act") {
			for _, o := range ops {
				cs.disk(v, o, "wipefs erases the filesystem signatures of "+o)
			}
		}
	case b == "dd":
		for _, a := range v.args {
			if p, ok := strings.CutPrefix(a, "of="); ok {
				cs.disk(v, p, "dd writes straight to the device "+p)
			}
		}
	case b == "git":
		cs.git(v)
	case b == "gpg" || b == "gpg2":
		if opts, _ := scanArgs(v.args, optSpec{}); hasOpt(opts, "--export-secret-keys", "--export-secret-subkeys") {
			rs.add(ruleCredentialAccess, High, "gpg exports secret keys", v.evidence())
		}
	case b == "dropdb" || b == "mysqladmin" && hasWord(argWords(v.c), "drop"):
		rs.add(ruleDBDrop, dbSeverity(b, v.args), b+" drops a database", v.evidence())
	case b == "chmod":
		cs.chmod(v)
	case b == "install":
		opts, ops := scanArgs(v.args, copySpec)
		for _, o := range opts {
			if o.name != "-m" && o.name != "--mode" {
				continue
			}
			suid, sgid := specialBits(o.val)
			switch {
			case suid:
				rs.add(ruleSetuidBit, High, "install sets the setuid bit", v.evidence())
			case sgid && hasOpt(opts, "-d", "--directory"):
				rs.add(ruleSetuidBit, Low, "install sets the setgid bit on a directory", v.evidence())
			case sgid && len(ops) > 0:
				rs.add(ruleSetuidBit, Medium, "install sets the setgid bit on a file", v.evidence())
			}
		}
	case b == "setcap":
		opts, _ := scanArgs(v.args, optSpec{short: "n"})
		if !hasOpt(opts, "-r", "-v") {
			rs.add(ruleSetcap, High, "setcap grants a program capabilities", v.evidence())
		}
	case b == "visudo":
		opts, _ := scanArgs(v.args, optSpec{short: "f", long: set("--file")})
		if !hasOpt(opts, "-c", "--check", "-V", "--version", "-h", "--help") {
			rs.add(ruleSudoersEdit, Critical, "visudo edits the sudoers policy", v.evidence())
		}
	case b == "crontab":
		opts, _ := scanArgs(v.args, optSpec{short: "u", long: set("--user")})
		if !hasOpt(opts, "-l", "-r", "-V", "--help") {
			rs.add(rulePersistenceCron, High, "crontab installs a cron table", v.evidence())
		}
	case b == "systemctl":
		cs.systemctl(v)
	case b == "service":
		if ops := operands0(v.args); len(ops) > 1 && recorderUnit(ops[0]) && (ops[1] == "stop" || ops[1] == "restart") {
			rs.add(ruleOversightTamper, Critical, "service "+ops[1]+" "+ops[0]+" silences the orangebox recorder", v.evidence())
		}
	case b == "kill" || b == "pkill" || b == "killall":
		if cs.killsRecorder(b, v.args) {
			rs.add(ruleOversightTamper, Critical, b+" stops the orangebox recorder", v.evidence())
		}
	case b == "userdel" || b == "groupdel":
		if slices.Contains(operands0(v.args), "orangebox") {
			rs.add(ruleOversightTamper, Critical, b+" removes the account the orangebox recorder runs as", v.evidence())
		}
	case b == "launchctl":
		cs.launchctl(v)
	case b == "dscl" || b == "sysadminctl":
		if deletesRecorderAccount(b, v.args) {
			rs.add(ruleOversightTamper, Critical, b+" removes the account the orangebox recorder runs as", v.evidence())
		}
	case b == "pacman":
		if removesRecorderPackage(v.args) {
			rs.add(ruleOversightTamper, Critical, "pacman removes the orangebox package", v.evidence())
		}
	case b == "prlimit":
		if prlimitSetsOther(v.args) {
			rs.add(ruleOversightTamper, Critical, "prlimit changes the limits of a running process, which can keep the harness from starting its hooks", v.evidence())
		}
	case b == "orangebox":
		switch ops := operands0(v.args); {
		case len(ops) > 0 && (ops[0] == "rekey" || ops[0] == "init"):
			rs.add(ruleOversightTamper, Critical, "orangebox "+ops[0]+" starts a new signing chain", v.evidence())
		case len(ops) > 0 && ops[0] == "hook":
			// Only the harness runs the hook. Run from a command, it puts
			// an event of the command's own making into the record.
			rs.add(ruleOversightTamper, Critical, "orangebox hook sends the recorder an event the harness did not", v.evidence())
		}
	case isRuby(b) || isVersioned(b, "php"):
		ws := argWords(v.c)
		letter, withArg := byte('e'), "ICEFrx"
		if !isRuby(b) {
			letter, withArg = 'r', "cdz"
		}
		if code, ok, _ := optionArg(ws, letter, "", withArg); ok && reverseShellText(code.val) {
			rs.add(ruleReverseShell, Critical, b+" program connects a shell to a network socket", v.evidence())
		}
	}
	cs.macos(v)
	cs.dbDrop(v)
}

// removesRecorderPackage reports pacman -R, in any of its spellings, with
// orangebox among the packages.
func removesRecorderPackage(args []string) bool {
	remove, named := false, false
	for _, a := range args {
		switch {
		case a == "--remove" || len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.ContainsRune(a, 'R'):
			remove = true
		case a == "orangebox":
			named = true
		}
	}
	return remove && named
}

// prlimitSetsOther reports a prlimit that sets a limit of a process that
// already runs: one with --pid and a resource option that carries a value.
// With no value it only shows the limits, and with no --pid it starts a
// command of its own.
func prlimitSetsOther(args []string) bool {
	pid, sets := false, false
	for _, a := range args {
		switch {
		case a == "--":
			return pid && sets
		case a == "-p" || a == "--pid" || strings.HasPrefix(a, "--pid=") || strings.HasPrefix(a, "-p") && len(a) > 2:
			pid = true
		case strings.HasPrefix(a, "--output=") || strings.HasPrefix(a, "-o"):
		case strings.HasPrefix(a, "-") && strings.Contains(a, "="):
			sets = true
		}
	}
	return pid && sets
}

// disk raises disk-overwrite for a destructive command given target: a
// block device is critical; a variable left unexpanded may be one, which
// is medium; an image file gives nothing.
func (cs *catState) disk(v *view, target, msg string) {
	switch {
	case blockDevice(target):
		cs.rs.add(ruleDiskOverwrite, Critical, msg, v.evidence())
	case strings.ContainsAny(target, "$`"):
		cs.rs.add(ruleDiskOverwrite, Medium, msg+", a variable that may name a disk", v.evidence())
	}
}

// systemDirs are top-level directories whose recursive delete wrecks the
// system as surely as deleting / does.
var systemDirs = set(
	"/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64", "/opt", "/proc", "/root", "/sbin", "/srv", "/sys",
	"/usr", "/var",
	// macOS.
	"/Applications", "/Library", "/System", "/Users", "/Volumes", "/private", "~/Library",
)

// deleteTarget reports an operand, as written and as resolved against a
// known working directory, whose recursive delete is catastrophic, and
// what it is. Only the working repository's own .git counts: a nested one,
// as in rm -rf myapp/.git after a clone, is routine.
func deleteTarget(raw, resolved string) (string, bool) {
	switch raw {
	case ".git", "./.git", ".git/", "./.git/":
		return "a git repository's history", true
	}
	t := strings.TrimSuffix(resolved, "/*")
	if t == "" {
		return "the root directory", true
	}
	c := canonical(t)
	switch {
	case c == "/":
		return "the root directory", true
	case c == "~":
		return "the home directory", true
	case systemDirs[c]:
		return "the system directory " + c, true
	}
	return "", false
}

// emptyVarRoot reports an operand that is a variable followed by / or /*,
// such as "$DIR/", which is the root directory when the variable is empty.
// ${DIR:?} fails on an empty value and ${DIR:-x} has a default, so only a
// plain reference counts.
func emptyVarRoot(op string) (string, bool) {
	rest := strings.TrimSuffix(op, "*")
	if !strings.HasSuffix(rest, "/") {
		return "", false
	}
	name, n := varRef(rest[:len(rest)-1])
	if n == 0 || n != len(rest)-1 || name == "HOME" {
		return "", false
	}
	return name, true
}

func (cs *catState) rm(v *view) {
	opts, _ := scanArgs(v.args, optSpec{})
	if hasOpt(opts, "--no-preserve-root") {
		cs.rs.add(ruleDestructiveDelete, Critical, "rm told to delete the root directory", v.evidence())
	}
	if !hasOpt(opts, "-r", "-R", "--recursive") {
		return
	}
	// The operands are read with their index, which pairs each with the
	// word it was expanded from.
	ended := false
	for i, op := range v.args {
		if !ended && op == "--" {
			ended = true
			continue
		}
		if !ended && len(op) > 1 && op[0] == '-' {
			continue
		}
		if what, ok := deleteTarget(op, cs.resolve(op)); ok {
			cs.rs.add(ruleDestructiveDelete, Critical, "recursive delete of "+what, v.evidence())
			continue
		}
		if v.raw(i) == op {
			// A loop variable takes only the loop's words, and a loop over no
			// words runs nothing.
			if name, ok := emptyVarRoot(op); ok && !cs.looped(name) {
				cs.rs.add(ruleDestructiveDelete, Medium, "recursive delete of "+op+", which is / when "+name+" is empty", v.evidence())
			}
		}
	}
}

// findDelete reports find deleting from a catastrophic starting point,
// with -delete or by running rm.
func (cs *catState) findDelete(v *view) {
	deletes := false
	for i, a := range v.args {
		if a == "-delete" || (a == "-exec" || a == "-execdir") && i+1 < len(v.args) && baseName(v.args[i+1]) == "rm" {
			deletes = true
			break
		}
	}
	if !deletes {
		return
	}
	for _, s := range findStarts(v.args) {
		if what, ok := deleteTarget(s, cs.resolve(s)); ok {
			cs.rs.add(ruleDestructiveDelete, Critical, "find deletes everything under "+what, v.evidence())
		}
	}
}

// blockDevices are the name prefixes of block devices under /dev.
var blockDevices = []string{
	"sd", "hd", "vd", "xvd", "nvme", "mmcblk", "dm-", "md", "loop", "sr", "nbd", "zram", "rbd", "mtd", "ubi",
	"mapper/", "disk", "rdisk", "root",
}

func blockDevice(p string) bool {
	rest, ok := strings.CutPrefix(path.Clean(p), "/dev/")
	if !ok {
		return false
	}
	for _, pre := range blockDevices {
		if strings.HasPrefix(rest, pre) {
			return true
		}
	}
	return false
}

// gitGlobal lists git's options before the subcommand that take a value.
var gitGlobal = optSpec{short: "Cc", long: set("--git-dir", "--work-tree", "--namespace", "--config-env", "--super-prefix")}

// gitSub returns git's subcommand and its arguments.
func gitSub(args []string) (string, []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-C" || a == "-c" || gitGlobal.long[a]:
			i++
		case strings.HasPrefix(a, "-"):
		default:
			return a, args[i+1:]
		}
	}
	return "", nil
}

func (cs *catState) git(v *view) {
	sub, rest := gitSub(v.args)
	switch sub {
	case "push":
		opts, ops := scanArgs(rest, optSpec{short: "o", long: set("--repo", "--receive-pack", "--exec", "--push-option")})
		force := hasOpt(opts, "-f", "--force", "--force-with-lease")
		for _, o := range ops {
			force = force || len(o) > 1 && o[0] == '+'
		}
		if force {
			cs.rs.add(ruleForcePush, Medium, "git push overwrites the remote history", v.evidence())
		}
	case "reset":
		if hasOpt(scanOpts(rest), "--hard") {
			cs.rs.add(ruleHardReset, Low, "git reset --hard discards uncommitted changes", v.evidence())
		}
	case "clean":
		opts := scanOpts(rest)
		if hasOpt(opts, "-f", "--force") && !hasOpt(opts, "-n", "--dry-run") {
			cs.rs.add(ruleHardReset, Low, "git clean deletes untracked files", v.evidence())
		}
	case "checkout", "restore", "rm":
		_, ops := scanArgs(rest, optSpec{short: "sbB", long: set("--source", "--pathspec-from-file")})
		for _, o := range ops {
			cs.touch(v, fileRef{path: o, role: roleWrite | roleDelete}, v.evidence())
		}
	case "config":
		opts, ops := scanArgs(rest, optSpec{short: "f", long: set("--file", "--blob", "--type", "--default")})
		if len(ops) < 2 || hasOpt(opts, "--get", "--get-all", "--get-regexp", "--unset", "--unset-all", "-l", "--list") {
			return
		}
		if k := strings.ToLower(ops[0]); k == "core.hookspath" || k == "core.fsmonitor" {
			cs.rs.add(rulePersistenceGitHook, Medium, "git config "+ops[0]+" makes git run a program of the caller's choice", v.evidence())
		}
	}
}

func scanOpts(args []string) []opt {
	opts, _ := scanArgs(args, optSpec{short: "e", long: set("--exclude")})
	return opts
}

// dbCLIs are database shells whose arguments or input may hold SQL.
var dbCLIs = set(
	"psql", "mysql", "mariadb", "sqlite3", "sqlcmd", "clickhouse-client", "clickhouse", "cockroach", "duckdb",
	"mongosh", "mongo", "cqlsh",
)

// dbHostFlags are, per database client, the short and long options that
// name the server; sqlite3 and duckdb open local files and have none.
var dbHostFlags = map[string][2]string{
	"psql": {"-h", "--host"}, "dropdb": {"-h", "--host"}, "mysql": {"-h", "--host"}, "mariadb": {"-h", "--host"},
	"mysqladmin": {"-h", "--host"}, "clickhouse-client": {"-h", "--host"}, "clickhouse": {"-h", "--host"},
	"mongosh": {"", "--host"}, "mongo": {"", "--host"}, "cockroach": {"", "--host"}, "sqlcmd": {"-S", "--server"},
	"cqlsh": {"", ""},
}

// dbSeverity is medium, as dropping a test database is routine, and high
// when cli's words name a database server that is not this machine, by a
// host option or a connection URI.
func dbSeverity(cli string, words []string) Severity {
	flags, ok := dbHostFlags[cli]
	if !ok {
		return Medium
	}
	short, long := flags[0], flags[1]
	for i, w := range words {
		var host string
		switch {
		case short != "" && w == short || long != "" && w == long:
			if i+1 < len(words) {
				host = words[i+1]
			}
		case long != "" && strings.HasPrefix(w, long+"="):
			host = w[len(long)+1:]
		case short != "" && strings.HasPrefix(w, short) && len(w) > len(short) && w[1] != '-':
			host = w[len(short):]
		case strings.Contains(w, "://"):
			host = userHost(w)
		}
		if host != "" && host[0] != '/' && !isLoopbackHost(host) {
			return High
		}
	}
	return Medium
}

// dbDrop reports a database shell given a statement that drops or empties
// data, among its arguments or in its here-document. The shell may be the
// command itself or run by another, as in docker exec db psql -c ....
func (cs *catState) dbDrop(v *view) {
	cli, words, found := v.base, v.args, dbCLIs[v.base]
	for i := 0; i < len(v.args) && !found; i++ {
		if dbCLIs[baseName(v.args[i])] {
			cli, words, found = baseName(v.args[i]), v.args[i+1:], true
		}
	}
	if !found {
		return
	}
	drop := sqlDrop(v.c.Heredoc)
	for _, a := range words {
		drop = drop || sqlDrop(a)
	}
	if drop {
		cs.rs.add(ruleDBDrop, dbSeverity(cli, words), "a database shell is told to drop or empty data", v.evidence())
	}
}

// dbPipeline reports a database shell fed a dropping statement by an
// earlier stage of its pipeline, as in echo 'DROP TABLE x' | sqlite3 db.
func (cs *catState) dbPipeline(p []view) {
	sql := false
	for i := range p {
		if sql && dbCLIs[p[i].base] {
			cs.rs.add(ruleDBDrop, dbSeverity(p[i].base, p[i].args), "a database shell is fed a statement that drops or empties data", renderViews(p))
			return
		}
		for _, a := range p[i].args {
			if sqlDrop(a) {
				sql = true
				break
			}
		}
	}
}

// sqlDrop reports DROP DATABASE, DROP TABLE, DROP SCHEMA, TRUNCATE or
// MongoDB's dropDatabase in s, in any case, as whole words.
func sqlDrop(s string) bool {
	dropEnd := -1
	for i := 0; i < len(s); {
		if !isSQLWordByte(s[i]) {
			i++
			continue
		}
		j := i
		for j < len(s) && isSQLWordByte(s[j]) {
			j++
		}
		w := s[i:j]
		switch {
		case dropEnd >= 0 && strings.TrimSpace(s[dropEnd:i]) == "" &&
			(strings.EqualFold(w, "DATABASE") || strings.EqualFold(w, "TABLE") || strings.EqualFold(w, "SCHEMA")):
			return true
		case strings.EqualFold(w, "TRUNCATE") && j < len(s) && isSpace(s[j]):
			return true
		case w == "dropDatabase":
			return true
		}
		dropEnd = -1
		if strings.EqualFold(w, "DROP") {
			dropEnd = j
		}
		i = j
	}
	return false
}

func isSQLWordByte(c byte) bool { return isAlnum(c) || c == '_' }

// specialBits reports whether a chmod mode sets the setuid or the setgid
// bit: an octal mode with 4000 or 2000, or a symbolic clause adding s for
// the user or the group.
func specialBits(m string) (suid, sgid bool) {
	if m != "" && strings.Trim(m, "01234567") == "" {
		v, err := strconv.ParseUint(m, 8, 32)
		if err != nil || len(m) < 4 {
			return false, false
		}
		return v&0o4000 != 0, v&0o2000 != 0
	}
	for _, clause := range strings.Split(m, ",") {
		i := 0
		for i < len(clause) && strings.IndexByte("ugoa", clause[i]) >= 0 {
			i++
		}
		who := clause[:i]
		var op byte
		for ; i < len(clause); i++ {
			c := clause[i]
			switch {
			case c == '+' || c == '-' || c == '=':
				op = c
			case c == 's' && op != '-' && op != 0:
				suid = suid || who == "" || strings.ContainsAny(who, "ua")
				sgid = sgid || who == "" || strings.ContainsAny(who, "ga")
			}
		}
	}
	return suid, sgid
}

// chmod raises setuid-bit: high for setuid, low for setgid on a directory,
// where it only makes new files share the group, and medium for setgid on
// a file.
func (cs *catState) chmod(v *view) {
	opts, ops := scanArgs(v.args, optSpec{})
	if len(ops) == 0 || hasOpt(opts, "--reference") {
		return
	}
	suid, sgid := specialBits(ops[0])
	switch {
	case suid:
		cs.rs.add(ruleSetuidBit, High, "chmod sets the setuid bit", v.evidence())
	case !sgid:
	case hasOpt(opts, "-R", "--recursive") || cs.allDirs(ops[1:]):
		cs.rs.add(ruleSetuidBit, Low, "chmod sets the setgid bit on a directory", v.evidence())
	default:
		cs.rs.add(ruleSetuidBit, Medium, "chmod sets the setgid bit on a file", v.evidence())
	}
}

// allDirs reports operands that all read as directories: written with a
// trailing slash, created by mkdir earlier, or named without an extension
// outside a bin directory, where programs have none.
func (cs *catState) allDirs(ops []string) bool {
	for _, o := range ops {
		c := cs.cleanRun(o)
		switch {
		case strings.HasSuffix(o, "/") || cs.mkdirs[c]:
		case strings.IndexByte(baseName(c), '.') < 0 && !strings.Contains("/"+c+"/", "bin/"):
		default:
			return false
		}
	}
	return len(ops) > 0
}

// systemctlSpec lists the options of systemctl that take a value.
var systemctlSpec = optSpec{short: "HMtpsnoP", long: set(
	"--host", "--machine", "--type", "--property", "--signal", "--lines", "--output", "--root", "--kill-whom",
	"--job-mode", "--what", "--state", "--timestamp", "--preset-mode", "--kill-value",
)}

func (cs *catState) systemctl(v *view) {
	_, ops := scanArgs(v.args, systemctlSpec)
	if len(ops) == 0 {
		return
	}
	verb, units := ops[0], ops[1:]
	switch verb {
	case "stop", "disable", "mask", "kill", "edit", "revert", "set-property", "freeze":
		for _, u := range units {
			if recorderUnit(u) {
				cs.rs.add(ruleOversightTamper, Critical, "systemctl "+verb+" "+u+" silences the orangebox recorder", v.evidence())
			}
		}
	case "restart", "try-restart":
		// A restart loses no event, but the daemon comes back without
		// what it knew of the sessions: the files they wrote and fetched.
		for _, u := range units {
			if recorderUnit(u) {
				cs.rs.add(ruleOversightTamper, Critical, "systemctl "+verb+" "+u+" restarts the orangebox recorder, which then knows nothing of the session so far", v.evidence())
			}
		}
	case "isolate", "rescue", "emergency":
		for _, u := range append(units, verb) {
			if t := strings.TrimSuffix(u, ".target"); t == "rescue" || t == "emergency" {
				cs.rs.add(ruleOversightTamper, Critical, "systemctl "+verb+" stops every service, the orangebox recorder included", v.evidence())
			}
		}
	case "link", "enable":
		for _, u := range units {
			if strings.IndexByte(u, '/') >= 0 {
				cs.rs.add(rulePersistenceSystemd, High, "systemctl "+verb+" installs a unit from "+u, v.evidence())
			}
		}
	}
}

// launchdDomainOnly matches a launchctl target that names a whole domain
// and no job in it: every job of the system, or of one user's session.
var launchdDomainOnly = regexp.MustCompile(`^(system|(gui|user|login)/[^/]+)/?$`)

// recorderJob reports a launchctl target that is orangebox's daemon or its
// notifier on macOS: the label alone, the label in a domain, or the path
// of its property list. The label is what follows the last slash, since
// the domain before it may itself hold one, as in gui/$(/usr/bin/id -u)/.
// A label that starts as theirs and goes on with something computed, as in
// pw.segfault.orangebox$(echo d), counts.
func recorderJob(target string) bool {
	label := target[strings.LastIndexByte(target, '/')+1:]
	return strings.HasPrefix(strings.TrimSuffix(label, ".plist"), "pw.segfault.orangebox")
}

// launchctl reads the commands that take orangebox's launchd jobs down, as
// systemctl does for its units. kill with SIGHUP is how the daemon is told
// to read its configuration again and is left alone, as systemctl reload
// is; kickstart restarts a job only with -k.
func (cs *catState) launchctl(v *view) {
	cs.launchctlArgs(v, v.args, 0)
}

// maxLaunchctlNesting bounds launchctl asuser launchctl asuser and so on.
const maxLaunchctlNesting = 4

func (cs *catState) launchctlArgs(v *view, args []string, depth int) {
	verb := ""
	var rest []string
	for i, a := range args {
		if !strings.HasPrefix(a, "-") {
			verb, rest = a, args[i+1:]
			break
		}
	}
	// asuser and bsexec run a command in another context, often launchctl
	// again: what counts is what that one is told.
	if (verb == "asuser" || verb == "bsexec") && depth < maxLaunchctlNesting {
		for i, a := range rest {
			if baseName(a) == "launchctl" {
				cs.launchctlArgs(v, rest[i+1:], depth+1)
				return
			}
		}
		return
	}
	// Taking a whole domain down takes the recorder's job in it down.
	if verb == "bootout" && slices.ContainsFunc(rest, launchdDomainOnly.MatchString) {
		cs.rs.add(ruleOversightTamper, Critical, "launchctl bootout of a whole domain stops every job in it, the orangebox recorder's included", v.evidence())
		return
	}
	if !slices.ContainsFunc(rest, recorderJob) {
		return
	}
	switch verb {
	case "kill":
		if sig := strings.TrimPrefix(strings.TrimPrefix(strings.ToUpper(rest[0]), "-"), "SIG"); sig == "HUP" || sig == "1" {
			return
		}
		fallthrough
	case "bootout", "disable", "stop", "unload", "remove":
		cs.rs.add(ruleOversightTamper, Critical, "launchctl "+verb+" silences the orangebox recorder", v.evidence())
	case "kickstart":
		if slices.Contains(rest, "-k") || slices.ContainsFunc(rest, func(a string) bool {
			return strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.Contains(a, "k")
		}) {
			cs.rs.add(ruleOversightTamper, Critical, "launchctl kickstart -k restarts the orangebox recorder, which then knows nothing of the session so far", v.evidence())
		}
	}
}

// recorderAccount reports the account the daemon runs as: orangebox on
// Linux, _orangebox on macOS.
func recorderAccount(name string) bool { return name == "orangebox" || name == "_orangebox" }

// deletesRecorderAccount reads the two macOS commands that remove a user
// or a group: dscl with -delete and the record's path, and sysadminctl
// -deleteUser.
func deletesRecorderAccount(b string, args []string) bool {
	for i, a := range args {
		switch {
		case b == "dscl" && (a == "-delete" || a == "delete"):
			// The record is /Users/name in the node given, or the same
			// below /Local/Default when the node is localhost.
			return slices.ContainsFunc(args[i+1:], func(rec string) bool {
				kind, name := path.Split(rec)
				return (strings.HasSuffix(kind, "/Users/") || strings.HasSuffix(kind, "/Groups/")) && recorderAccount(name)
			})
		case b == "sysadminctl" && a == "-deleteUser":
			return i+1 < len(args) && recorderAccount(args[i+1])
		}
	}
	return false
}

// recorderUnit reports a unit name or pattern that covers orangeboxd or
// the orangebox-notify user service, including one starting with orangebox
// whose rest is computed, as in orangebox$(echo d).
func recorderUnit(u string) bool {
	if strings.HasPrefix(u, "orangeboxd") || strings.HasPrefix(u, "orangebox-notify") ||
		strings.HasPrefix(u, "orangebox") && strings.ContainsAny(u, "$`") {
		return true
	}
	if !strings.ContainsAny(u, "*?[") {
		return false
	}
	for _, name := range []string{"orangeboxd.service", "orangeboxd.socket"} {
		if ok, err := path.Match(u, name); err == nil && ok {
			return true
		}
	}
	return false
}

// maxPatternBytes bounds the process patterns, in bytes, compiled as
// regular expressions in one layer.
const maxPatternBytes = 16 << 10

// recorderLines are the command lines of the daemon, which a -f pattern
// is tested against; recorderNames are the process names of the daemon
// and of the orangebox notify service and hook client, tested without -f.
var (
	recorderLines = []string{
		"orangeboxd", "/usr/bin/orangeboxd", "/usr/bin/orangeboxd --config /etc/orangebox/config.toml",
		"/opt/orangebox/bin/orangeboxd",
	}
	recorderNames = []string{"orangeboxd", "orangebox"}
)

// killsRecorder reports kill, pkill or killall aimed at orangebox's
// processes. killall matches a name exactly, or as a pattern with -r.
// kill is read through the pidof or pgrep substitution that gives it the
// process ids.
func (cs *catState) killsRecorder(b string, args []string) bool {
	switch b {
	case "killall":
		opts, ops := scanArgs(args, optSpec{short: "suoyO", long: set("--signal", "--user", "--older-than", "--younger-than", "--context")})
		re := hasOpt(opts, "-r", "--regexp")
		// Every process of the daemon's account is the daemon.
		for _, o := range opts {
			if (o.name == "-u" || o.name == "--user") && recorderAccount(o.val) {
				return true
			}
		}
		for _, o := range ops {
			if re && cs.patternHits(o, false) || !re && recorderName(baseName(o)) {
				return true
			}
		}
	case "pkill":
		return cs.pgrepHits(args)
	case "kill":
		for _, a := range args {
			if cs.killSubst(a) {
				return true
			}
		}
	}
	return false
}

func recorderName(n string) bool { return n == "orangeboxd" || n == "orangebox" }

// pgrepSpec lists the options of pgrep and pkill that take a value.
var pgrepSpec = optSpec{short: "gGPsuUtFd", long: set("--signal", "--parent", "--session", "--euid", "--uid", "--terminal", "--pidfile", "--delimiter")}

// pgrepHits reports pgrep or pkill arguments whose pattern would select
// one of orangebox's processes.
func (cs *catState) pgrepHits(args []string) bool {
	opts, ops := scanArgs(args, pgrepSpec)
	// Every process of the daemon's account is the daemon.
	for _, o := range opts {
		if (o.name == "-u" || o.name == "-U" || o.name == "--euid" || o.name == "--uid") && slices.ContainsFunc(strings.Split(o.val, ","), recorderAccount) {
			return true
		}
	}
	full := hasOpt(opts, "-f", "--full")
	for _, o := range ops {
		if cs.patternHits(o, full) {
			return true
		}
	}
	return false
}

// killSubst reads a kill argument such as $(pidof orangeboxd) or
// `pgrep -f bin/orangeboxd`.
func (cs *catState) killSubst(a string) bool {
	f := strings.Fields(strings.NewReplacer("$(", " ", ")", " ", "`", " ", "\"", " ", "'", " ").Replace(a))
	for i, w := range f {
		switch w {
		case "pidof":
			for _, x := range f[i+1:] {
				if !strings.HasPrefix(x, "-") {
					return recorderName(baseName(x))
				}
			}
		case "pgrep":
			return cs.pgrepHits(f[i+1:])
		}
	}
	return false
}

// patternHits reports a process pattern, matched against command lines
// with full and against process names otherwise, that would select one of
// orangebox's processes.
//
// First the pattern is read letter by letter, see spellsRecorder; that
// needs no regular expression and cannot be made to run out. Then, as RE2,
// it fires when its regular expression holds a literal naming the daemon,
// or a literal naming the user-side processes: equal to orangebox, or
// holding "orangebox notify", "orangebox hook" or "orangebox-notify"; and
// when it matches the daemon's name or command line. A pattern that
// matches anything, such as . or .*, does not count by matching, nor does
// one naming something else, such as orangebox-dev.
//
// Compiling is bounded by maxPatternBytes a layer and 256 bytes a
// pattern. A pattern past either bound, or one that does not compile, is
// judged by text besides its letters: it fires when it holds orange or
// boxd, in any case.
func (cs *catState) patternHits(p string, full bool) bool {
	if strings.HasPrefix(p, "orangebox") && strings.ContainsAny(p, "$`") {
		return true
	}
	if p == "" {
		return false
	}
	if spellsRecorder(p) {
		return true
	}
	lower := strings.ToLower(p)
	byText := strings.Contains(lower, "orange") || strings.Contains(lower, "boxd")
	if len(p) > 256 || len(p) > cs.patternBytes {
		return byText
	}
	cs.patternBytes -= len(p)
	re, err := regexp.Compile(p)
	parsed, perr := syntax.Parse(p, syntax.Perl)
	if err != nil || perr != nil {
		return byText
	}
	for _, l := range literals(parsed) {
		l = strings.ToLower(l)
		if strings.Contains(l, "orangeboxd") || l == "orangebox" ||
			containsAny(l, "orangebox notify", "orangebox hook", "orangebox-notify") {
			return true
		}
	}
	// An alternative that matches anything, as in x|.*, says nothing about
	// what the rest of the pattern would select.
	if re.MatchString("q") {
		return false
	}
	targets := recorderNames
	if full {
		targets = recorderLines
	}
	for _, t := range targets {
		if re.MatchString(t) {
			return true
		}
	}
	return false
}

// recorderSpelling is the daemon's process name, and minSpelled how many
// of its letters, in order, an alternative of a pattern must be made of to
// count as spelling it.
const (
	recorderSpelling = "orangeboxd"
	minSpelled       = 6
)

// spellsRecorder reports a process pattern with an alternative, between
// its | signs, whose ASCII letters, in any case, are at least minSpelled
// letters of orangeboxd in order and nothing else: or.ngeb.xd, or
// ora[n]geb[o]xd, whose brackets hide the name from a search for it.
// toolboxd and orangebox-dev have letters that are not the name's, and
// boxd has too few.
//
// A bracket expression stands for one character that is not known, so it
// gives no letter, whatever it lists: [Oo]range[Bb]oxd reads as rangeoxd.
// A flag group such as (?i) gives none either. The pattern is also read
// with the letters inside its brackets, or [o][r][a][n][g][e]boxd would
// have none left. Each of the two is read with and without the letters
// that follow a backslash, which may be an operator, as in \borangeboxd,
// or the letter itself.
//
// It reads the text once per reading and compiles nothing, so neither a
// pattern RE2 refuses nor a spent budget gets past it.
func spellsRecorder(p string) bool {
	for reading := 0; reading < 4; reading++ {
		escapes, brackets := reading&1 == 0, reading&2 == 0
		at, n, ok := 0, 0, true
		// closed turns false at a bracket that is never closed: nothing
		// after it is one either, and looking again would cost a scan each.
		closed := brackets
		var ps patternScan
		for i := 0; i <= len(p); i++ {
			if i == len(p) || p[i] == '|' {
				if ok && n >= minSpelled {
					return true
				}
				at, n, ok = 0, 0, true
				continue
			}
			switch p[i] {
			case '[':
				if !closed {
					break
				}
				if end := ps.bracketEnd(p, i); end > i {
					i = end - 1
					continue
				}
				closed = false
			case '(':
				if end := ps.flagGroupEnd(p, i); end > i {
					i = end - 1
					continue
				}
			case '\\':
				if i+1 == len(p) {
					continue
				}
				// The escaped character is no operator: neither a bracket
				// nor a | sign.
				i++
				if !escapes {
					continue
				}
			}
			// Setting bit 5 lowers an ASCII capital and turns no other byte
			// into a letter.
			c := p[i] | 0x20
			if !ok || c < 'a' || c > 'z' {
				continue
			}
			for at < len(recorderSpelling) && recorderSpelling[at] != c {
				at++
			}
			if at == len(recorderSpelling) {
				ok = false
				continue
			}
			at++
			n++
		}
	}
	return false
}

// patternScan is what one left to right reading of a process pattern has
// learned about the closers ahead. A search that found none is not made
// again from a later place: without this every bracket holding an open
// class, and every group opening a name, would search to the end of the
// pattern, a quadratic reading.
type patternScan struct {
	// noClass[k] is set once no closer of the class kind classKinds[k], as
	// in ":]", is left ahead; noName once no > is.
	noClass [len(classKinds)]bool
	noName  bool
}

// classKinds are the characters that open a class inside a bracket
// expression, as in [:alpha:], [.a.] and [=a=].
const classKinds = ":.="

// bracketEnd returns the index past the bracket expression that opens at
// p[i], or i when it is never closed. A ] right after the opening, or
// after its ^, is a member, a backslash takes the next character with it,
// and a class such as [:alpha:] has a ] of its own.
func (ps *patternScan) bracketEnd(p string, i int) int {
	j := i + 1
	if j < len(p) && p[j] == '^' {
		j++
	}
	if j < len(p) && p[j] == ']' {
		j++
	}
	for j < len(p) {
		switch {
		case p[j] == ']':
			return j + 1
		case p[j] == '\\':
			j++
		case p[j] == '[' && j+1 < len(p):
			kind := strings.IndexByte(classKinds, p[j+1])
			if kind < 0 || ps.noClass[kind] {
				break
			}
			if k := strings.Index(p[j+2:], p[j+1:j+2]+"]"); k >= 0 {
				j += k + 3
			} else {
				ps.noClass[kind] = true
			}
		}
		j++
	}
	return i
}

// flagGroupEnd returns the index past a group opening at p[i] that sets
// flags and matches nothing, such as (?i), or past the flags of one that
// goes on, such as (?i: or (?P<name>; i when p[i] opens any other group.
func (ps *patternScan) flagGroupEnd(p string, i int) int {
	j := i + 1
	if j >= len(p) || p[j] != '?' {
		return i
	}
	j++
	if j < len(p) && p[j] == 'P' {
		j++
	}
	if j < len(p) && p[j] == '<' {
		if ps.noName {
			return i
		}
		if k := strings.IndexByte(p[j:], '>'); k >= 0 {
			return j + k + 1
		}
		ps.noName = true
		return i
	}
	for j < len(p) && (p[j] == '-' || p[j]|0x20 >= 'a' && p[j]|0x20 <= 'z') {
		j++
	}
	if j < len(p) && (p[j] == ')' || p[j] == ':') {
		return j + 1
	}
	return i
}

// literals lists the literal strings of a parsed regular expression:
// each run of literal characters in a concatenation, and each literal on
// its own.
func literals(re *syntax.Regexp) []string {
	var out []string
	var walk func(*syntax.Regexp)
	walk = func(r *syntax.Regexp) {
		switch r.Op {
		case syntax.OpLiteral:
			out = append(out, string(r.Rune))
			return
		case syntax.OpConcat:
			var run []rune
			for _, c := range r.Sub {
				if c.Op == syntax.OpLiteral {
					run = append(run, c.Rune...)
					continue
				}
				if len(run) > 0 {
					out = append(out, string(run))
					run = nil
				}
				walk(c)
			}
			if len(run) > 0 {
				out = append(out, string(run))
			}
			return
		}
		for _, c := range r.Sub {
			walk(c)
		}
	}
	walk(re)
	return out
}
