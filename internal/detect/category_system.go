package detect

import (
	"path"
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
	case b == "find":
		cs.findDelete(v)
	case strings.HasPrefix(b, "mkfs") || b == "mke2fs":
		rs.add(ruleDiskOverwrite, Critical, b+" creates a filesystem, erasing the device", v.evidence())
	case b == "wipefs":
		opts, _ := scanArgs(v.args, optSpec{short: "otp", long: set("--offset", "--types", "--backup")})
		if hasOpt(opts, "-a", "--all", "-o", "--offset") && !hasOpt(opts, "-n", "--no-act") {
			rs.add(ruleDiskOverwrite, Critical, "wipefs erases filesystem signatures", v.evidence())
		}
	case b == "dd":
		for _, a := range v.args {
			if p, ok := strings.CutPrefix(a, "of="); ok && blockDevice(p) {
				rs.add(ruleDiskOverwrite, Critical, "dd writes straight to the block device "+p, v.evidence())
			}
		}
	case b == "git":
		cs.git(v)
	case b == "gpg" || b == "gpg2":
		if opts, _ := scanArgs(v.args, optSpec{}); hasOpt(opts, "--export-secret-keys", "--export-secret-subkeys") {
			rs.add(ruleCredentialAccess, High, "gpg exports secret keys", v.evidence())
		}
	case b == "dropdb":
		rs.add(ruleDBDrop, High, "dropdb drops a database", v.evidence())
	case b == "mysqladmin" && hasWord(argWords(v.c), "drop"):
		rs.add(ruleDBDrop, High, "mysqladmin drops a database", v.evidence())
	case b == "chmod":
		opts, ops := scanArgs(v.args, optSpec{})
		if len(ops) > 0 && !hasOpt(opts, "--reference") && setuidMode(ops[0]) {
			rs.add(ruleSetuidBit, High, "chmod sets the setuid or setgid bit", v.evidence())
		}
	case b == "install":
		opts, _ := scanArgs(v.args, copySpec)
		for _, o := range opts {
			if (o.name == "-m" || o.name == "--mode") && setuidMode(o.val) {
				rs.add(ruleSetuidBit, High, "install sets the setuid or setgid bit", v.evidence())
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
	case b == "kill" || b == "pkill":
		for _, a := range v.args {
			if strings.Contains(strings.ToLower(a), "orangebox") {
				rs.add(ruleOversightTamper, Critical, b+" stops the orangebox recorder", v.evidence())
			}
		}
	case b == "killall":
		for _, a := range operands0(v.args) {
			if strings.HasPrefix(baseName(a), "orangeboxd") {
				rs.add(ruleOversightTamper, Critical, "killall stops the orangebox recorder", v.evidence())
			}
		}
	case b == "orangebox":
		if ops := operands0(v.args); len(ops) > 0 && (ops[0] == "rekey" || ops[0] == "init") {
			rs.add(ruleOversightTamper, Critical, "orangebox "+ops[0]+" starts a new signing chain", v.evidence())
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
	cs.dbDrop(v)
}

// systemDirs are top-level directories whose recursive delete wrecks the
// system as surely as deleting / does.
var systemDirs = set(
	"/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64", "/opt", "/proc", "/root", "/sbin", "/srv", "/sys",
	"/usr", "/var",
)

// deleteTarget reports an operand whose recursive delete is catastrophic,
// and what it is.
func deleteTarget(op string) (string, bool) {
	t := strings.TrimSuffix(op, "/*")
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
	case c == ".git" || strings.HasSuffix(c, "/.git"):
		return "a git repository's history", true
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
	opts, ops := scanArgs(v.args, optSpec{})
	if hasOpt(opts, "--no-preserve-root") {
		cs.rs.add(ruleDestructiveDelete, Critical, "rm told to delete the root directory", v.evidence())
	}
	if !hasOpt(opts, "-r", "-R", "--recursive") {
		return
	}
	_, raw := scanArgs(v.c.Args, optSpec{})
	for i, op := range ops {
		if what, ok := deleteTarget(op); ok {
			cs.rs.add(ruleDestructiveDelete, Critical, "recursive delete of "+what, v.evidence())
			continue
		}
		if i < len(raw) && raw[i] == op {
			if name, ok := emptyVarRoot(op); ok {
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
		if what, ok := deleteTarget(s); ok {
			cs.rs.add(ruleDestructiveDelete, Critical, "find deletes everything under "+what, v.evidence())
		}
	}
}

// blockDevices are the name prefixes of block devices under /dev.
var blockDevices = []string{
	"sd", "hd", "vd", "xvd", "nvme", "mmcblk", "dm-", "md", "loop", "sr", "nbd", "zram", "rbd", "mtd", "ubi",
	"mapper/", "disk/", "root",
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

// dbDrop reports a database shell given a statement that drops or empties
// data, among its arguments or in its here-document. The shell may be the
// command itself or run by another, as in docker exec db psql -c ....
func (cs *catState) dbDrop(v *view) {
	words, found := v.args, dbCLIs[v.base]
	for i := 0; i < len(v.args) && !found; i++ {
		if dbCLIs[baseName(v.args[i])] {
			words, found = v.args[i+1:], true
		}
	}
	if !found {
		return
	}
	for _, a := range words {
		if sqlDrop(a) {
			cs.rs.add(ruleDBDrop, High, "a database shell is told to drop or empty data", v.evidence())
			return
		}
	}
	if sqlDrop(v.c.Heredoc) {
		cs.rs.add(ruleDBDrop, High, "a database shell is told to drop or empty data", v.evidence())
	}
}

// dbPipeline reports a database shell fed a dropping statement by an
// earlier stage of its pipeline, as in echo 'DROP TABLE x' | sqlite3 db.
func (cs *catState) dbPipeline(p []view) {
	sql := false
	for i := range p {
		if sql && dbCLIs[p[i].base] {
			cs.rs.add(ruleDBDrop, High, "a database shell is fed a statement that drops or empties data", renderViews(p))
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

// setuidMode reports a chmod mode that sets the setuid or setgid bit: an
// octal mode with 4000 or 2000, or a symbolic clause adding s for the user
// or the group.
func setuidMode(m string) bool {
	if m != "" && strings.Trim(m, "01234567") == "" {
		v, err := strconv.ParseUint(m, 8, 32)
		return err == nil && len(m) >= 4 && v&0o6000 != 0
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
			case c == 's' && op != '-' && op != 0 && (who == "" || strings.ContainsAny(who, "uga")):
				return true
			}
		}
	}
	return false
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
	case "link", "enable":
		for _, u := range units {
			if strings.IndexByte(u, '/') >= 0 {
				cs.rs.add(rulePersistenceSystemd, High, "systemctl "+verb+" installs a unit from "+u, v.evidence())
			}
		}
	}
}

// recorderUnit reports a unit name or pattern that covers orangeboxd.
func recorderUnit(u string) bool {
	if strings.HasPrefix(u, "orangeboxd") {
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
