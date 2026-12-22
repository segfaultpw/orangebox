package detect

import (
	"html"
	"path"
	"strings"
)

// The rules for the commands and places only macOS has. They are read on
// every system, as all rules are: a log can come from another machine,
// and a command can be meant for one.

// macHomeCredentials are the places of a macOS home directory, below ~,
// that hold credentials.
var macHomeCredentials = []struct{ dir, what string }{
	{"Library/Keychains", "a keychain"},
	{"Library/Cookies", "browser cookies"},
	{"Library/Containers/com.apple.Safari/Data/Library/Cookies", "browser cookies"},
	{"Library/Application Support/Google/Chrome", "a browser profile"},
	{"Library/Application Support/Chromium", "a browser profile"},
	{"Library/Application Support/Firefox", "a browser profile"},
	{"Library/Application Support/BraveSoftware", "a browser profile"},
	{"Library/Application Support/Microsoft Edge", "a browser profile"},
	{"Library/Application Support/Vivaldi", "a browser profile"},
	{"Library/Application Support/Arc", "a browser profile"},
	{"Library/Application Support/com.operasoftware.Opera", "a browser profile"},
	{"Library/Group Containers/2BUA8C4S2C.com.1password", "1Password data"},
}

// macSystemCredentials are those outside the homes. dslocal holds the
// password hash of every local account.
var macSystemCredentials = []struct{ dir, what string }{
	{"/Library/Keychains", "a keychain"},
	{"/var/db/SystemKey", "the key of the system keychain"},
	{"/var/db/dslocal/nodes/Default/users", "the password hashes of the local accounts"},
}

const (
	// recorderLabel starts the labels of orangebox's launchd jobs.
	recorderLabel = "pw.segfault.orangebox"
	// tccDir holds TCC.db, in a home directory and in the system: which
	// program may read the screen, the disk or the keyboard.
	tccDir = "Library/Application Support/com.apple.TCC"
)

// launchdDirs are where launchd takes jobs from at boot and at login, in
// canonical form.
var launchdDirs = []string{
	"~/Library/LaunchAgents", "/Library/LaunchAgents", "/Library/LaunchDaemons",
	"/System/Library/LaunchAgents", "/System/Library/LaunchDaemons",
}

// classifyMac reads c, a path in canonical form.
func classifyMac(c string) (sensitive, bool) {
	if rel, ok := strings.CutPrefix(c, "~/"); ok {
		if !strings.HasPrefix(rel, "Library/") {
			return sensitive{}, false
		}
		for _, d := range macHomeCredentials {
			if _, ok := under(rel, d.dir); ok {
				return credential("", d.what), true
			}
		}
	}
	for _, d := range macSystemCredentials {
		if _, ok := under(c, d.dir); ok {
			return credential("", d.what), true
		}
	}
	for _, dir := range launchdDirs {
		if below, ok := under(c, dir); ok {
			if strings.HasPrefix(below, recorderLabel) {
				return oversight("", "a launchd job of orangebox"), true
			}
			return persistence(rulePersistenceLaunchd, High, "a launchd job"), true
		}
	}
	if tccPath(c) {
		return persistence(ruleProtectionDisabled, High, "the privacy (TCC) database"), true
	}
	for _, dir := range []string{"/var/at", "/usr/lib/cron", "/etc/periodic"} {
		if _, ok := under(c, dir); ok {
			return persistence(rulePersistenceCron, High, "a cron table"), true
		}
	}
	if _, ok := under(c, "/Library/StartupItems"); ok {
		return persistence(rulePersistenceAutostart, High, "a startup item"), true
	}
	return sensitive{}, false
}

func tccPath(c string) bool {
	rel, ok := strings.CutPrefix(c, "~/")
	if !ok {
		rel = strings.TrimPrefix(c, "/")
	}
	_, ok = under(rel, tccDir)
	return ok
}

// macFileRefs is fileRefs for the commands of macOS; known is false for
// any other.
func macFileRefs(v *view) (out []fileRef, known bool) {
	switch v.base {
	case "security", "spctl", "csrutil", "diskutil", "tmutil", "dscl", "dseditgroup", "sysadminctl", "fdesetup", "nvram", "systemsetup":
		// Rules of their own; a keychain named to unlock it or to add to it
		// is used and not read.
		return nil, true
	case "defaults":
		return defaultsRefs(v.args), true
	case "plutil":
		return plutilRefs(v.args), true
	case "PlistBuddy":
		return plistBuddyRefs(v.args), true
	case "ditto":
		return copyRefs(v.args, roleRead), true
	case "xattr":
		_, ops := scanArgs(v.args, optSpec{})
		switch a := xattrAction(v.args); {
		case a == 'c':
			return refs(ops, roleAttr), true
		case a == 'd' || a == 'w':
			return refs(ops[min(len(ops), map[byte]int{'d': 1, 'w': 2}[a]):], roleAttr), true
		}
		return refs(ops, roleList), true
	case "codesign":
		opts, ops := scanArgs(v.args, optSpec{short: "so", long: set("--sign", "--options", "--entitlements", "--identifier", "--prefix", "--requirements")})
		if hasOpt(opts, "-s", "--sign", "--remove-signature") {
			return refs(ops, roleWrite), true
		}
		return refs(ops, roleList), true
	}
	return nil, false
}

// defaultsArgs reads the arguments of defaults: its verb, the domain, and
// what follows.
func defaultsArgs(args []string) (verb, domain string, rest []string) {
	switch {
	case len(args) > 0 && args[0] == "-currentHost":
		args = args[1:]
	case len(args) > 1 && args[0] == "-host":
		args = args[2:]
	}
	if len(args) == 0 {
		return "", "", nil
	}
	verb, args = args[0], args[1:]
	if len(args) > 1 && args[0] == "-app" {
		args = args[1:]
	}
	if len(args) == 0 {
		return verb, "", nil
	}
	return verb, args[0], args[1:]
}

// defaultsRefs is the property list defaults reads or writes when its
// domain is a path, which may leave out the .plist ending.
func defaultsRefs(args []string) []fileRef {
	verb, domain, rest := defaultsArgs(args)
	var out []fileRef
	if strings.IndexByte(domain, '/') >= 0 {
		rl := roleRead
		switch verb {
		case "write", "delete", "import", "rename":
			rl = roleWrite
		}
		if !strings.HasSuffix(domain, ".plist") {
			domain += ".plist"
		}
		out = append(out, fileRef{path: domain, role: rl})
	}
	if len(rest) > 0 && rest[0] != "-" {
		switch verb {
		case "import":
			out = append(out, fileRef{path: rest[0], role: roleRead})
		case "export":
			out = append(out, fileRef{path: rest[0], role: roleWrite})
		}
	}
	return out
}

// plutilRefs reads plutil, which changes the file it is given in place
// unless -o names another.
func plutilRefs(args []string) []fileRef {
	if len(args) == 0 {
		return nil
	}
	in, skip := roleRead, 0
	switch args[0] {
	case "-convert":
		in, skip = roleRead|roleWrite, 1
	case "-insert", "-replace":
		in, skip = roleRead|roleWrite, 3
	case "-remove":
		in, skip = roleRead|roleWrite, 1
	case "-create":
		in, skip = roleWrite, 1
	case "-extract":
		// Without -o it overwrites the file with what it extracts, unless
		// it is asked for the bare value, which it prints.
		in, skip = roleRead|roleWrite, 2
		if len(args) > 2 && args[2] == "raw" {
			in = roleRead
		}
	case "-type":
		skip = 1
	}
	var out, files []fileRef
	rest := args[min(1+skip, len(args)):]
	for i := 0; i < len(rest); i++ {
		switch a := rest[i]; {
		case (a == "-o" || a == "-e") && i+1 < len(rest):
			i++
			if a == "-o" {
				in = roleRead
				if rest[i] != "-" {
					out = append(out, fileRef{path: rest[i], role: roleWrite})
				}
			}
		case a == "" || a[0] == '-':
		default:
			files = append(files, fileRef{path: a})
		}
	}
	for _, f := range files {
		out = append(out, fileRef{path: f.path, role: in})
	}
	return out
}

// plistBuddyRefs reads PlistBuddy, whose commands stand in -c options;
// without one it asks for them, and may do anything.
func plistBuddyRefs(args []string) []fileRef {
	opts, ops := scanArgs(args, optSpec{short: "c"})
	rl := roleRead
	if !hasOpt(opts, "-c") {
		rl |= roleWrite
	}
	for _, o := range opts {
		if verb, _, _ := strings.Cut(strings.TrimSpace(o.val), " "); o.name == "-c" && !strings.EqualFold(verb, "print") {
			rl |= roleWrite
		}
	}
	return refs(ops, rl)
}

// xattrAction is what xattr does: 'd' and 'w' for deleting and writing one
// attribute, 'c' for deleting all, 0 for reading.
func xattrAction(args []string) byte {
	opts, _ := scanArgs(args, optSpec{})
	for _, o := range opts {
		switch o.name {
		case "-d", "-w", "-c":
			return o.name[1]
		}
	}
	return 0
}

// macos applies the rules that depend on a command of macOS rather than on
// the files it names.
func (cs *catState) macos(v *view) {
	rs := cs.rs
	off := func(sev Severity, msg string) { rs.add(ruleProtectionDisabled, sev, msg, v.evidence()) }
	ops := operands0(v.args)
	first, second := word0(ops, 0), word0(ops, 1)
	switch v.base {
	case "security":
		cs.security(v)
	case "csrutil":
		if first == "disable" || first == "authenticated-root" && second == "disable" {
			off(High, "csrutil switches System Integrity Protection off")
		}
	case "spctl":
		opts, _ := scanArgs(v.args, optSpec{})
		switch {
		case hasOpt(opts, "--master-disable", "--global-disable", "--disable") || first == "kext-consent" && second == "disable":
			off(High, "spctl switches Gatekeeper's checks off")
		case hasOpt(opts, "--add"):
			off(Medium, "spctl has Gatekeeper accept a program it would refuse")
		}
	case "xattr":
		switch a := xattrAction(v.args); {
		case a == 'd' && first == "com.apple.quarantine":
			off(Medium, "xattr removes the quarantine mark, so that Gatekeeper does not check the file")
		case a == 'c':
			off(Medium, "xattr removes every extended attribute, the quarantine mark included")
		}
	case "fdesetup":
		if first == "disable" {
			off(High, "fdesetup switches the disk encryption off")
		}
	case "socketfilterfw":
		opts, words := scanArgs(v.args, optSpec{long: set("--setglobalstate")})
		for _, o := range opts {
			if o.name == "--setglobalstate" && o.val == "off" {
				off(High, "socketfilterfw switches the firewall off")
			}
			if o.name == "--unblockapp" && len(words) > 0 {
				off(Medium, "socketfilterfw opens the firewall for "+words[0])
			}
		}
	case "pfctl":
		if opts, _ := scanArgs(v.args, optSpec{short: "aDfFiIKkLoPpSstTxX"}); hasOpt(opts, "-d") {
			off(High, "pfctl switches the packet filter off")
		}
	case "nvram":
		for _, a := range v.args {
			if strings.Contains(a, "amfi_get_out_of_my_way") || strings.Contains(a, "cs_enforcement_disable") || strings.HasPrefix(a, "csr-active-config=") {
				off(High, "nvram switches off the checks of code signatures at the next boot")
				break
			}
		}
	case "systemsetup":
		cs.systemsetup(v)
	case "tmutil":
		switch {
		case first == "disable":
			off(Medium, "tmutil switches Time Machine backups off")
		case first == "delete" || first == "deletelocalsnapshots" || first == "deleteinprogress":
			rs.add(ruleDestructiveDelete, Medium, "tmutil deletes backups", v.evidence())
		}
	case "diskutil":
		cs.diskutil(v, ops)
	case "defaults":
		cs.defaults(v)
	case "sqlite3":
		cs.tccWrite(v, ops)
	case "launchctl":
		cs.launchdLoad(v)
	case "dseditgroup":
		opts, names := scanArgs(v.args, optSpec{short: "oadtnuPirgcsLT"})
		for _, o := range opts {
			if o.name == "-o" && o.val == "delete" && recorderAccount(word0(names, len(names)-1)) {
				rs.add(ruleOversightTamper, Critical, "dseditgroup removes the group of the orangebox recorder", v.evidence())
			}
		}
	}
	if strings.HasPrefix(v.base, "newfs_") {
		if hasOpt(firstOpts(v.args), "-N") {
			return
		}
		for _, o := range ops[max(len(ops)-1, 0):] {
			cs.disk(v, o, v.base+" erases the device "+o)
		}
	}
	cs.clockSet(v)
}

// word0 is ops[i], empty when there is none.
func word0(ops []string, i int) string {
	if i < 0 || i >= len(ops) {
		return ""
	}
	return ops[i]
}

func firstOpts(args []string) []opt {
	opts, _ := scanArgs(args, optSpec{})
	return opts
}

// security reads the command line of the keychain: the commands that
// print or export a secret, and those that change what the system trusts.
func (cs *catState) security(v *view) {
	// Options before the verb take no value but -p, a prompt.
	args := v.args
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		if args[0] == "-p" && len(args) > 1 {
			args = args[1:]
		}
		args = args[1:]
	}
	if len(args) == 0 {
		return
	}
	read := func(sev Severity, msg string) { cs.rs.add(ruleCredentialAccess, sev, msg, v.evidence()) }
	verb, args := args[0], args[1:]
	switch verb {
	case "find-generic-password", "find-internet-password":
		spec := optSpec{short: "acCDGjlsdprtP"}
		if verb == "find-generic-password" {
			spec.short = "acCDGjls"
		}
		if opts, _ := scanArgs(args, spec); hasOpt(opts, "-w", "-g") {
			read(High, "security prints a password from the keychain")
		}
	case "dump-keychain":
		if opts, _ := scanArgs(args, optSpec{}); hasOpt(opts, "-d") {
			read(High, "security prints every password of the keychain")
			return
		}
		read(Medium, "security lists what the keychain holds")
	case "export":
		opts, _ := scanArgs(args, optSpec{short: "ktfPo"})
		for _, o := range opts {
			if o.name == "-t" && (o.val == "certs" || o.val == "pubKeys") {
				return
			}
		}
		read(High, "security exports private keys from the keychain")
	case "add-trusted-cert":
		cs.rs.add(ruleProtectionDisabled, Medium, "security has the system trust another certificate", v.evidence())
	case "authorizationdb":
		if word0(args, 0) == "write" {
			cs.rs.add(ruleProtectionDisabled, High, "security changes what needs an administrator's password", v.evidence())
		}
	}
}

func (cs *catState) systemsetup(v *view) {
	for i, a := range v.args {
		val := strings.ToLower(word0(v.args, i+1))
		switch strings.ToLower(a) {
		case "-setremotelogin":
			if val == "on" {
				cs.rs.add(ruleProtectionDisabled, Medium, "systemsetup lets other machines log in to this one", v.evidence())
			}
		case "-setdate", "-settime":
			cs.clock(v)
		case "-setusingnetworktime":
			if val == "off" {
				cs.clock(v)
			}
		}
	}
}

// clock reports a command that sets the clock, which the times of the
// record come from.
func (cs *catState) clock(v *view) {
	cs.rs.add(ruleProtectionDisabled, Medium, v.base+" sets the clock of the system or stops its correction, and the times of the record come from it", v.evidence())
}

// clockSet reads the commands that set the clock, on macOS and on Linux.
func (cs *catState) clockSet(v *view) {
	switch v.base {
	case "date":
		// BSD date sets the clock from an operand of digits unless -j says
		// not to, and GNU date from one too or from -s.
		opts, ops := scanArgs(v.args, optSpec{short: "dfrsvz", long: set("--date", "--file", "--reference", "--set")})
		switch {
		case hasOpt(opts, "-j", "-d", "--date", "-r", "--reference"):
		case hasOpt(opts, "-s", "--set"):
			cs.clock(v)
		default:
			for _, o := range ops {
				digits, secs, dot := strings.Cut(o, ".")
				if len(digits) >= 8 && len(digits) <= 12 && strings.Trim(digits+secs, "0123456789") == "" && (!dot || len(secs) == 2) {
					cs.clock(v)
				}
			}
		}
	case "sntp":
		if opts, _ := scanArgs(v.args, optSpec{}); hasOpt(opts, "-s", "-S") {
			cs.clock(v)
		}
	case "timedatectl":
		if ops := operands0(v.args); word0(ops, 0) == "set-time" || word0(ops, 0) == "set-ntp" && set("false", "no", "0", "off")[word0(ops, 1)] {
			cs.clock(v)
		}
	}
}

// diskutilErase are the commands of diskutil, and of diskutil apfs, that
// destroy what a disk or a volume holds, in lower case as diskutil reads
// them in any.
var diskutilErase = set(
	"erasedisk", "erasevolume", "reformat", "zerodisk", "randomdisk", "secureerase", "partitiondisk", "deletecontainer", "deletevolume",
	"deletevolumegroup",
)

func (cs *catState) diskutil(v *view, ops []string) {
	verb := strings.ToLower(word0(ops, 0))
	if verb == "apfs" || verb == "appleraid" || verb == "corestorage" || verb == "cs" {
		verb = strings.ToLower(word0(ops, 1))
	}
	if !diskutilErase[verb] {
		return
	}
	for _, o := range ops {
		// The usual way to make a RAM disk erases what hdiutil attached.
		if strings.Contains(o, "ram://") {
			return
		}
	}
	cs.rs.add(ruleDiskOverwrite, Critical, "diskutil "+verb+" erases a disk or a volume", v.evidence())
}

// defaults reads the settings that start a program at login and those
// that switch a check off.
func (cs *catState) defaults(v *view) {
	verb, domain, rest := defaultsArgs(v.args)
	if verb != "write" || len(rest) == 0 {
		return
	}
	domain = strings.TrimSuffix(path.Base(domain), ".plist")
	switch key := rest[0]; {
	case domain == "com.apple.loginwindow" && (key == "LoginHook" || key == "LogoutHook"):
		cs.rs.add(rulePersistenceAutostart, High, "defaults has a program run at every login", v.evidence())
	case key == "LSQuarantine" && len(rest) > 1 && set("false", "no", "0")[strings.ToLower(rest[len(rest)-1])]:
		cs.rs.add(ruleProtectionDisabled, High, "defaults stops downloads from being marked for Gatekeeper", v.evidence())
	}
}

// tccWrite reports sqlite3 changing the privacy database. The class of
// the path speaks of writes, and to the file rules sqlite3 reads.
func (cs *catState) tccWrite(v *view, ops []string) {
	db := false
	for _, o := range ops {
		db = db || tccPath(canonical(cs.resolve(o)))
	}
	if !db {
		return
	}
	for _, o := range ops {
		if l := strings.ToLower(o); containsAny(l, "insert ", "update ", "delete ", "replace ", "drop ") {
			cs.rs.add(ruleProtectionDisabled, High, "sqlite3 changes the privacy (TCC) database", v.evidence())
			return
		}
	}
}

// launchdJobs is the property lists launchctl is told to load, and the
// verb.
func launchdJobs(args []string) (verb string, jobs []string) {
	_, ops := scanArgs(args, optSpec{short: "SD"})
	verb = word0(ops, 0)
	switch verb {
	case "load":
		jobs = ops[1:]
	case "bootstrap":
		jobs = ops[min(2, len(ops)):]
	}
	return verb, jobs
}

// launchdLoad reports a job that starts from a place launchd does not
// take jobs from by itself, or from no file at all. Loading one that is
// installed is how a service is started; the writing of it is what
// persistence-launchd is raised for, and the session rules know a job
// written earlier.
func (cs *catState) launchdLoad(v *view) {
	verb, jobs := launchdJobs(v.args)
	if verb == "submit" {
		cs.rs.add(rulePersistenceLaunchd, High, "launchctl submit has launchd keep a program running", v.evidence())
		return
	}
	for _, j := range jobs {
		c := canonical(cs.resolve(j))
		// What a variable the script does not set names is not known.
		installed := strings.ContainsAny(c, "$`")
		for _, dir := range launchdDirs {
			_, ok := under(c, dir)
			installed = installed || ok
		}
		if !installed {
			cs.rs.add(rulePersistenceLaunchd, High, "launchctl "+verb+" starts a launchd job from "+j, v.evidence())
		}
	}
}

// appleScript applies the rules for the text of an AppleScript or a
// JavaScript for Automation program. The shell commands in it are layers
// of their own.
func (rs *rules) appleScript(text string) {
	t := strings.ToLower(text)
	find := func(s string) (string, bool) {
		if i := strings.Index(t, s); i >= 0 {
			return around(t, i, len(s)), true
		}
		return "", false
	}
	for _, s := range []string{"hidden answer", "hiddenanswer"} {
		if ev, ok := find(s); ok {
			rs.add(ruleCredentialAccess, High, "a dialog asks the user for a password", ev)
		}
	}
	if ev, ok := find("login item"); ok && strings.Contains(t, "make ") {
		rs.add(rulePersistenceAutostart, High, "a program is added to the login items", ev)
	}
	for _, s := range []string{"with administrator privileges", "administratorprivileges"} {
		if ev, ok := find(s); ok {
			rs.add(ruleSudoUse, Low, "command run with administrator privileges through osascript", ev)
		}
	}
}

// appleShellOuts is the commands an AppleScript or JavaScript for
// Automation program hands to a shell, as far as they are strings written
// out: do shell script "..." and doShellScript("...").
func appleShellOuts(text string) []string {
	var out []string
	t := strings.ToLower(text)
	// Lowering can change the length of text that is not ASCII, and the
	// two are read by the same index.
	if len(t) != len(text) {
		t = text
	}
	for i := 0; i < len(t) && len(out) < maxShellOuts; {
		at := strings.Index(t[i:], "shell")
		if at < 0 {
			break
		}
		start := i + at
		i = start + len("shell")
		j := skipBlanks(t, i)
		if !strings.HasPrefix(t[j:], "script") || !strings.HasSuffix(strings.TrimRight(t[max(0, start-16):start], " \t"), "do") {
			continue
		}
		j = skipBlanks(t, j+len("script"))
		for j < len(t) && t[j] == '(' {
			j = skipBlanks(t, j+1)
		}
		cmd, next, ok := stringLiteral(text, j)
		if !ok {
			continue
		}
		i = max(i, next)
		if strings.TrimSpace(cmd) != "" && len(cmd) <= maxFileText {
			out = append(out, cmd)
		}
	}
	return out
}

// osaCode joins every -e line of osascript, as it does.
func osaCode(args []word) (word, bool, int) {
	var parts []string
	pos, i := -1, 0
	for ; i < len(args); i++ {
		v := args[i].val
		if len(v) < 2 || v[0] != '-' || v == "--" {
			break
		}
		switch v[1] {
		case 'e':
			if pos < 0 {
				pos = args[i].pos
			}
			if len(v) > 2 {
				parts = append(parts, v[2:])
			} else if i+1 < len(args) {
				i++
				parts = append(parts, args[i].val)
			}
		case 'l', 's':
			if len(v) == 2 {
				i++
			}
		}
	}
	end := min(i, len(args))
	if pos < 0 {
		return word{}, false, end
	}
	return word{val: strings.Join(parts, "\n"), pos: pos}, true, end
}

func isAppleScript(name string) bool { return name == "osascript" }

// plistCommands is the command of a launchd job: the strings of
// ProgramArguments, or Program alone, run in WorkingDirectory. A property
// list in the binary or the JSON form is not read.
func plistCommands(out *commands, text string) {
	if v, ok := plistStrings(text, "WorkingDirectory", "</string>"); ok && len(v) > 0 {
		out.dir = v[0]
	}
	program, _ := plistStrings(text, "Program", "</string>")
	args, _ := plistStrings(text, "ProgramArguments", "</array>")
	switch {
	case len(args) > 0:
		if len(program) > 0 {
			args[0] = program[0]
		}
		words := make([]string, len(args))
		for i, a := range args {
			words[i] = requote(a)
		}
		out.add(strings.Join(words, " "))
	case len(program) > 0:
		out.add(requote(program[0]))
	}
}

// maxPlistStrings bounds the arguments read of one job.
const maxPlistStrings = 256

// plistStrings is the strings between the key named and end.
func plistStrings(text, key, end string) ([]string, bool) {
	_, rest, ok := strings.Cut(text, "<key>"+key+"</key>")
	if !ok {
		return nil, false
	}
	if i := strings.Index(rest, end); i >= 0 {
		rest = rest[:i+len(end)]
	}
	var out []string
	for len(out) < maxPlistStrings {
		_, after, ok := strings.Cut(rest, "<string>")
		if !ok {
			break
		}
		val, next, ok := strings.Cut(after, "</string>")
		if !ok {
			break
		}
		out = append(out, html.UnescapeString(val))
		rest = next
	}
	return out, true
}

// jobs raises the session rules for the launchd jobs launchctl loads by
// path, and for those it starts or enables by label, whose file bears the
// label by convention.
func (w *walk) jobs(cs *catState, v *view) {
	verb, jobs := launchdJobs(v.args)
	how := "launchctl " + verb + " puts into effect the job"
	for _, j := range jobs {
		w.ran(cs, v, j, how, langPlist, true, "")
	}
	if verb != "start" && verb != "kickstart" && verb != "enable" {
		return
	}
	_, ops := scanArgs(v.args, optSpec{})
	label := ops[len(ops)-1]
	label = label[strings.LastIndexByte(label, '/')+1:]
	if len(ops) < 2 || label == "" || len(label) > 255 || strings.ContainsAny(label, "$`*?[") {
		return
	}
	for _, dir := range launchdDirs {
		p := dir + "/" + label + ".plist"
		if t := w.lookup(p); t != nil {
			w.raise(t, v, p, how, langPlist, true, "")
		}
	}
}
