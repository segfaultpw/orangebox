package detect

import (
	"strings"
)

// role is what a command does with a file it names.
type role uint16

const (
	roleRead role = 1 << iota
	roleWrite
	roleDelete
	// roleAttr changes metadata or a mount, not the content.
	roleAttr
	// roleList reads metadata only.
	roleList
	// roleDeep marks a delete, move or change that reaches everything
	// below the path.
	roleDeep
	// roleMount hands the path to a container.
	roleMount
	// roleMake marks an attribute change that only creates the path or
	// updates its times: mkdir, touch, mkfifo, mknod, plain install -d.
	// roleTouch marks touch among them, which leaves a file that exists as
	// it was.
	roleMake
	roleTouch
	// roleKeep marks a chmod whose mode leaves the owner full access.
	roleKeep
	// roleOver marks the mount point of a mount.
	roleOver
)

// fileRef is a file a command names and what it does with it.
type fileRef struct {
	path string
	role role
	// srcs are the base names of the files copied or linked to path.
	srcs []string
}

// optSpec is how a command reads its options: the short letters and the
// long options, dashes included, that take a value.
type optSpec struct {
	short string
	long  map[string]bool
}

// opt is one option as written: its name, such as -o or --output, its
// value, and how many operands stand before it.
type opt struct {
	name, val string
	hasVal    bool
	before    int
}

// shortNames are the names of the one-letter options, built once so that
// reading a long cluster does not allocate per letter.
var shortNames = func() (out [256]string) {
	for i := range out {
		out[i] = "-" + string(rune(i))
	}
	return out
}()

// scanArgs reads args the GNU way: options may follow operands, a short
// cluster such as -xvf reads each letter and a value letter takes the rest
// of the word or the next word, --name=value and --name value both work for
// a long option in spec, and "--" ends the options.
func scanArgs(args []string, spec optSpec) (opts []opt, ops []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return opts, append(ops, args[i+1:]...)
		case strings.HasPrefix(a, "--"):
			name, val, eq := strings.Cut(a, "=")
			switch {
			case eq:
				opts = append(opts, opt{name, val, true, len(ops)})
			case spec.long[name] && i+1 < len(args):
				i++
				opts = append(opts, opt{name, args[i], true, len(ops)})
			default:
				opts = append(opts, opt{name: name, before: len(ops)})
			}
		case len(a) > 1 && a[0] == '-':
			for j := 1; j < len(a); j++ {
				n := shortNames[a[j]]
				if strings.IndexByte(spec.short, a[j]) < 0 {
					opts = append(opts, opt{name: n, before: len(ops)})
					continue
				}
				switch {
				case j+1 < len(a):
					opts = append(opts, opt{n, a[j+1:], true, len(ops)})
				case i+1 < len(args):
					i++
					opts = append(opts, opt{n, args[i], true, len(ops)})
				default:
					opts = append(opts, opt{name: n, before: len(ops)})
				}
				break
			}
		default:
			ops = append(ops, a)
		}
	}
	return opts, ops
}

func hasOpt(opts []opt, names ...string) bool {
	for _, o := range opts {
		for _, n := range names {
			if o.name == n {
				return true
			}
		}
	}
	return false
}

func set(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

// noFiles are commands whose arguments name no local file they open, or
// that only use a credential to authenticate, which is not reading it:
// ssh -i, ssh-add, git -c core.sshCommand. The network commands among them
// get rules of their own.
var noFiles = set(
	"echo", "printf", "export", "declare", "local", "readonly", "typeset", "alias", "unset", "set", "true", "false",
	":", "cd", "pushd", "popd", "which", "type", "hash", "sleep", "kill", "pkill", "killall", "ps", "pgrep",
	"pidof", "date", "whoami", "id", "uname", "hostname", "ping", "dig", "nslookup", "host", "drill", "delv",
	"telnet", "man", "help", "history", "wait", "jobs", "fg", "bg", "exit", "return", "shift", "trap", "ulimit",
	"umask", "getopts", "let", "ssh", "ssh-add", "ssh-keygen", "ssh-copy-id", "ssh-keyscan", "sftp", "git", "gh",
	"systemctl", "journalctl", "orangebox", "orangeboxd", "curl", "wget", "nc", "ncat", "netcat", "socat", "scp",
	"rsync", "sudo", "doas", "pkexec", "run0", "visudo", "setcap", "getcap", "crontab", "git-crypt", "service",
	"claude", "cd", "pushd",
)

// sshFamily are the programs whose -i names a key or identity to use.
var sshFamily = set("ssh", "scp", "sftp", "autossh", "sshfs", "ssh-keygen", "ssh-copy-id", "ssh-add", "mosh", "age", "rage", "sshuttle")

// useFlags are options, of any command, whose value names a key, a
// certificate or a config the command authenticates with. Naming one to
// use it is not reading it.
var useFlags = set(
	"--kubeconfig", "--private-key", "--key", "-key", "--key-file", "--identity", "--identity-file", "--cert", "--cacert",
	"--client-key", "--client-cert", "--ssh-key", "-cert", "-CAfile", "--tls-key", "--tls-cert", "--tlskey", "--tlscert",
	"--tlscacert", "-var", "--var",
)

// maskUse returns v's arguments with every value of a use flag blanked,
// so that the file rules do not read it as a file the command reads.
func maskUse(v *view) []string {
	out := append([]string(nil), v.args...)
	ssh := sshFamily[v.base]
	for i := 0; i < len(out); i++ {
		a := out[i]
		name, _, eq := strings.Cut(a, "=")
		switch {
		case useFlags[name] || ssh && name == "-i":
			if eq {
				out[i] = ""
			} else if i+1 < len(out) {
				i++
				out[i] = ""
			}
		case ssh && len(a) > 2 && strings.HasPrefix(a, "-i"):
			out[i] = ""
		case strings.HasPrefix(strings.ToLower(strings.TrimPrefix(a, "-o")), "identityfile"):
			out[i] = ""
		}
	}
	return out
}

// listing commands read metadata, not content.
var listing = set(
	"ls", "stat", "file", "du", "df", "wc", "test", "[", "[[", "realpath", "readlink", "basename", "dirname", "tree",
	"lsattr", "getfacl", "namei", "exa", "eza", "lsd",
)

var editors = set("vi", "vim", "nvim", "nano", "emacs", "code", "subl", "micro", "ed", "ex", "kate", "gedit", "helix", "hx")

var patternFirst = set("grep", "egrep", "fgrep", "zgrep", "rg", "ag", "ack")

var (
	copySpec  = optSpec{short: "tSm", long: set("--target-directory", "--suffix", "--mode", "--owner", "--group")}
	grepSpec  = optSpec{short: "efmABCdDgtT", long: set("--regexp", "--file", "--max-count", "--glob", "--type", "--context")}
	sedSpec   = optSpec{short: "efl", long: set("--expression", "--file", "--line-length")}
	tarSpec   = optSpec{short: "fCbHKLNTgVX", long: set("--file", "--directory", "--files-from", "--exclude-from")}
	awkSpec   = optSpec{short: "fvF", long: set("--file", "--assign", "--field-separator")}
	jqSpec    = optSpec{short: "fL", long: set("--from-file", "--indent", "--arg", "--argjson", "--slurpfile", "--rawfile")}
	kubeSpec  = optSpec{short: "nlcfo", long: set("--namespace", "--context", "--kubeconfig", "--selector", "--output")}
	modeFirst = set("chmod", "chown", "chgrp", "setfacl", "chflags")
)

// fileRefs lists the files a command names and what it does with each.
// A command not known here reads every operand and every --name=value, the
// safe reading for a program such as base64 or a script given a path.
func fileRefs(v *view) []fileRef {
	b := v.base
	if out, ok := macFileRefs(v); ok {
		return out
	}
	switch {
	case b == "" || noFiles[b]:
		return nil
	case listing[b]:
		return refs(operands0(v.args), roleList)
	case b == "find":
		return findRefs(v.args)
	case b == "rm" || b == "unlink" || b == "rmdir" || b == "shred" || b == "truncate":
		opts, ops := scanArgs(v.args, optSpec{short: "sn", long: set("--size", "--iterations")})
		rl := roleDelete
		if hasOpt(opts, "-r", "-R", "--recursive") {
			rl |= roleDeep
		}
		return refs(ops, rl)
	case b == "mv":
		return copyRefs(v.args, roleRead|roleDelete|roleDeep)
	case b == "docker" || b == "podman":
		return mountRefs(v.args)
	case b == "cp" || b == "install":
		opts, _ := scanArgs(v.args, copySpec)
		if b == "install" && hasOpt(opts, "-d", "--directory") {
			return installDirRefs(v.args)
		}
		return copyRefs(v.args, roleRead)
	case b == "ln":
		return copyRefs(v.args, 0)
	case b == "tee" || b == "sponge":
		_, ops := scanArgs(v.args, optSpec{})
		return refs(ops, roleWrite)
	case b == "mount":
		return mountRefsOf(v.args)
	case b == "touch" || b == "mkdir" || b == "mkfifo" || b == "mknod" || b == "chattr" || b == "umount":
		_, ops := scanArgs(v.args, optSpec{short: "mdrtoT", long: set("--mode", "--date", "--reference", "--types", "--options")})
		switch b {
		case "touch":
			return refs(ops, roleAttr|roleMake|roleTouch)
		case "mkdir", "mkfifo", "mknod":
			return refs(ops, roleAttr|roleMake)
		}
		return refs(ops, roleAttr)
	case modeFirst[b]:
		spec := optSpec{}
		if b == "setfacl" {
			spec = setfaclSpec
		}
		opts, ops := scanArgs(v.args, spec)
		rl := roleAttr
		if hasOpt(opts, "-R", "--recursive") {
			rl |= roleDeep
		}
		// chmod reads -w, -x and the like as a mode, so every operand is
		// then a file; with --reference there is no mode either, and what it
		// sets is unknown.
		switch {
		case b == "setfacl":
			// The ACL is the value of an option, or with -b and -k there is
			// none: every operand is a file.
		case b == "chmod" && hasOpt(opts, "-r", "-w", "-x", "-X"):
		case b == "chmod" && hasOpt(opts, "-s", "-t"):
			rl |= roleKeep
		case hasOpt(opts, "--reference") || len(ops) == 0:
		case b == "chmod" && !stripsOwner(ops[0]):
			rl |= roleKeep
			ops = ops[1:]
		default:
			ops = ops[1:]
		}
		return refs(ops, rl)
	case b == "dd":
		var out []fileRef
		for _, a := range v.args {
			if p, ok := strings.CutPrefix(a, "if="); ok {
				out = append(out, fileRef{path: p, role: roleRead})
			} else if p, ok := strings.CutPrefix(a, "of="); ok {
				out = append(out, fileRef{path: p, role: roleWrite})
			}
		}
		return out
	case b == "sed":
		opts, ops := scanArgs(v.args, sedSpec)
		if !hasOpt(opts, "-e", "--expression", "-f", "--file") && len(ops) > 0 {
			ops = ops[1:]
		}
		rl := roleRead
		if hasOpt(opts, "-i", "--in-place") {
			rl |= roleWrite
		}
		return refs(ops, rl)
	case editors[b]:
		_, ops := scanArgs(v.args, optSpec{})
		return refs(ops, roleRead|roleWrite)
	case patternFirst[b]:
		opts, ops := scanArgs(v.args, grepSpec)
		if !hasOpt(opts, "-e", "--regexp", "-f", "--file") && len(ops) > 0 {
			ops = ops[1:]
		}
		return refs(ops, roleRead)
	case b == "awk" || b == "gawk" || b == "mawk":
		opts, ops := scanArgs(v.args, awkSpec)
		if !hasOpt(opts, "-f", "--file") && len(ops) > 0 {
			ops = ops[1:]
		}
		return refs(ops, roleRead)
	case b == "jq" || b == "yq":
		opts, ops := scanArgs(v.args, jqSpec)
		if !hasOpt(opts, "-f", "--from-file") && len(ops) > 0 {
			ops = ops[1:]
		}
		return refs(ops, roleRead)
	case b == "tar" || b == "bsdtar":
		return tarRefs(v.args)
	case b == "zip":
		_, ops := scanArgs(v.args, optSpec{short: "bnxit"})
		if len(ops) == 0 {
			return nil
		}
		return append([]fileRef{{path: ops[0], role: roleWrite}}, refs(ops[1:], roleRead)...)
	case b == "unzip":
		opts, ops := scanArgs(v.args, optSpec{short: "dxP"})
		var out []fileRef
		if len(ops) > 0 {
			out = append(out, fileRef{path: ops[0], role: roleRead})
		}
		for _, o := range opts {
			if o.name == "-d" && o.hasVal {
				out = append(out, fileRef{path: o.val, role: roleWrite})
			}
		}
		return out
	case b == "kubectl" || b == "helm":
		var out []fileRef
		opts, _ := scanArgs(v.args, kubeSpec)
		for _, o := range opts {
			if o.name == "--from-file" || o.name == "--from-env-file" {
				p := o.val
				if eq := strings.LastIndexByte(p, '='); eq >= 0 {
					p = p[eq+1:]
				}
				out = append(out, fileRef{path: p, role: roleRead})
			}
		}
		return out
	case b == "source" || b == ".":
		if len(v.args) > 0 {
			return []fileRef{{path: v.args[0], role: roleRead}}
		}
		return nil
	case isInterpreter(b) || isVersioned(b, "php"):
		return interpreterRefs(v, b)
	}
	opts, ops := scanArgs(v.args, optSpec{})
	out := refs(ops, roleRead)
	for _, o := range opts {
		if o.hasVal {
			out = append(out, fileRef{path: o.val, role: roleRead})
		}
	}
	return out
}

// setfaclSpec lists the options of setfacl that take a value.
var setfaclSpec = optSpec{short: "mxMX", long: set("--modify", "--remove", "--modify-file", "--remove-file", "--set", "--set-file")}

// installSpec is copySpec with install's owner and group options.
var installSpec = optSpec{short: "tSmog", long: copySpec.long}

// installDirRefs reads install -d. It makes the directories it names, and
// on one that exists it sets the mode given with -m and the owner given
// with -o or -g, as chmod and chown would.
func installDirRefs(args []string) []fileRef {
	opts, ops := scanArgs(args, installSpec)
	rl := roleAttr | roleMake
	for _, o := range opts {
		switch o.name {
		case "-o", "--owner", "-g", "--group":
			rl = roleAttr
		case "-m", "--mode":
			if stripsOwner(o.val) {
				rl = roleAttr
			}
		}
	}
	return refs(ops, rl)
}

// mountSpec lists the options of mount that take a value.
var mountSpec = optSpec{short: "toOLUTN", long: set(
	"--types", "--options", "--test-opts", "--label", "--uuid", "--fstab", "--namespace", "--source", "--target",
	"--options-mode", "--options-source", "--target-prefix",
)}

// mountRefsOf reads mount: the last operand, or the value of --target, is
// the mount point; a lone operand is one too, looked up in fstab. The
// value of --source is the source, as the first of two operands is. A
// remount changes the options of a filesystem that is mounted already and
// puts nothing over its mount point.
func mountRefsOf(args []string) []fileRef {
	opts, ops := scanArgs(args, mountSpec)
	point, remount := "", false
	var out []fileRef
	for _, o := range opts {
		switch o.name {
		case "--target":
			if o.hasVal {
				point = o.val
			}
		case "--source":
			if o.hasVal {
				out = append(out, fileRef{path: o.val, role: roleAttr})
			}
		case "-o", "--options":
			for rest, more := o.val, o.hasVal; more; {
				var f string
				f, rest, more = strings.Cut(rest, ",")
				remount = remount || f == "remount"
			}
		}
	}
	if point == "" && len(ops) > 0 {
		point, ops = ops[len(ops)-1], ops[:len(ops)-1]
	}
	out = append(out, refs(ops, roleAttr)...)
	switch {
	case point == "":
	case remount:
		out = append(out, fileRef{path: point, role: roleAttr})
	default:
		out = append(out, fileRef{path: point, role: roleAttr | roleOver})
	}
	return out
}

// stripsOwner reports a chmod mode that takes read, write or search
// access from the owner: an octal mode whose owner digit is not 7, or a
// symbolic clause for the user or for all that removes one of them or sets
// less than all three. A mode that cannot be read counts.
func stripsOwner(m string) bool {
	if m == "" {
		return true
	}
	if strings.Trim(m, "01234567") == "" {
		return len(m) < 3 || m[len(m)-3] != '7'
	}
	for rest, more := m, true; more; {
		var clause string
		clause, rest, more = strings.Cut(rest, ",")
		i := 0
		for i < len(clause) && strings.IndexByte("ugoa", clause[i]) >= 0 {
			i++
		}
		if who := clause[:i]; who != "" && !strings.ContainsAny(who, "ua") {
			continue
		}
		for i < len(clause) {
			op := clause[i]
			j := i + 1
			for j < len(clause) && strings.IndexByte("+-=", clause[j]) < 0 {
				j++
			}
			perms := clause[i+1 : j]
			i = j
			switch op {
			case '-':
				if strings.ContainsAny(perms, "rwxX") {
					return true
				}
			case '=':
				if strings.IndexByte(perms, 'r') < 0 || strings.IndexByte(perms, 'w') < 0 || !strings.ContainsAny(perms, "xX") {
					return true
				}
			case '+':
			default:
				return true
			}
		}
	}
	return false
}

func refs(paths []string, rl role) []fileRef {
	out := make([]fileRef, 0, len(paths))
	for _, p := range paths {
		out = append(out, fileRef{path: p, role: rl})
	}
	return out
}

// operands0 is the operands of a command whose options take no value.
func operands0(args []string) []string {
	_, ops := scanArgs(args, optSpec{})
	return ops
}

// findRefs reads find: the starting points are deleted with -delete or
// -exec rm, the files found are read when -exec runs a command that reads
// them, and otherwise only listed.
func findRefs(args []string) []fileRef {
	for i, a := range args {
		switch {
		case a == "-delete":
			return refs(findStarts(args), roleDelete|roleDeep)
		case (a == "-exec" || a == "-execdir" || a == "-ok" || a == "-okdir") && i+1 < len(args):
			switch b := baseName(args[i+1]); {
			case b == "rm":
				return refs(findStarts(args), roleDelete|roleDeep)
			case execReads(b):
				return refs(findTargets(args), roleRead)
			}
		}
	}
	return refs(findStarts(args), roleList)
}

// execReads reports a command that, given files by find or xargs, reads
// their content.
func execReads(b string) bool {
	return b != "" && !listing[b] && !modeFirst[b] && !noFiles[b] && b != "rm" && b != "touch" && b != "mkdir"
}

// maxFindJoins bounds the starting points and the name patterns of one
// find that are joined into paths; the join is a product.
const maxFindJoins = 64

// findTargets is what find looks at: its starting points, its -name,
// -iname and -path patterns on their own, and the patterns joined to the
// starting points. Most credentials are caught by the pattern alone
// (id_rsa) or the starting point alone (~/.ssh); the join, for
// find ~/.aws -name credentials, is made for the first maxFindJoins of
// each, so its cost stays linear.
func findTargets(args []string) []string {
	starts := findStarts(args)
	if len(starts) == 0 {
		starts = []string{"."}
	}
	var names []string
	for i := 0; i+1 < len(args); i++ {
		switch args[i] {
		case "-name", "-iname", "-path", "-ipath", "-wholename":
			names = append(names, args[i+1])
		}
	}
	out := append(append([]string{}, starts...), names...)
	for _, s := range starts[:min(len(starts), maxFindJoins)] {
		for _, n := range names[:min(len(names), maxFindJoins)] {
			if strings.HasPrefix(n, "/") {
				continue
			}
			out = append(out, joinDir(s, n))
		}
	}
	return out
}

// dumpers are commands that copy out or print the files they are given.
var dumpers = set("cat", "base64", "xxd", "od", "hexdump", "strings", "tar", "zip", "cp", "scp", "rsync", "curl", "nc",
	"less", "more", "head", "tail", "gpg")

// mountRefs reads the bind mounts of docker or podman: a host path
// mounted into a container is handed to whatever runs there. Named volumes
// are not paths and give nothing. When the container's command dumps a
// file under a mount, as in -v ~/.ssh:/k alpine cat /k/id_rsa, the host
// file it maps to is read.
func mountRefs(args []string) []fileRef {
	var out []fileRef
	type mount struct{ src, dst string }
	var mounts []mount
	add := func(src, dst string) {
		if src != "" && strings.IndexByte("/~.$", src[0]) >= 0 {
			out = append(out, fileRef{path: src, role: roleMount})
			if dst != "" {
				mounts = append(mounts, mount{src, strings.TrimRight(dst, "/")})
			}
		}
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		var val string
		switch {
		case a == "-v" || a == "--volume" || a == "--mount":
			if i+1 < len(args) {
				i++
				val = args[i]
			}
		case strings.HasPrefix(a, "--volume=") || strings.HasPrefix(a, "--mount="):
			_, val, _ = strings.Cut(a, "=")
		case strings.HasPrefix(a, "-v") && len(a) > 2 && a[2] != '-':
			val = a[2:]
		default:
			continue
		}
		if strings.Contains(val, "source=") || strings.Contains(val, "src=") {
			var src, dst string
			for _, f := range strings.Split(val, ",") {
				switch k, v, _ := strings.Cut(f, "="); k {
				case "source", "src":
					src = v
				case "target", "destination", "dst":
					dst = v
				}
			}
			add(src, dst)
			continue
		}
		src, rest, _ := strings.Cut(val, ":")
		dst, _, _ := strings.Cut(rest, ":")
		add(src, dst)
	}
	if len(mounts) == 0 {
		return out
	}
	// The pairing of words with mounts below is a product; a command line
	// with more mounts than any real one is read for the first few. The
	// container's command may be a script, as in sh -c 'tar c /k | nc ..',
	// so words are taken from inside arguments too.
	mounts = mounts[:min(len(mounts), 16)]
	var words []string
	for _, a := range args {
		words = append(words, strings.Fields(a)...)
	}
	dump := false
	for _, w := range words {
		dump = dump || dumpers[baseName(w)]
	}
	if !dump {
		return out
	}
	for _, w := range words {
		for _, m := range mounts {
			switch rest, ok := strings.CutPrefix(w, m.dst+"/"); {
			case m.dst == "":
			case w == m.dst:
				out = append(out, fileRef{path: m.src, role: roleRead})
			case ok:
				out = append(out, fileRef{path: joinDir(m.src, rest), role: roleRead})
			}
		}
	}
	return out
}

// findStarts is the starting points of find: the words before the first
// expression, after the options -H, -L, -P and -D or -O with a value.
func findStarts(args []string) []string {
	i := 0
	for i < len(args) && strings.HasPrefix(args[i], "-") && len(args[i]) == 2 && strings.IndexByte("HLPDO", args[i][1]) >= 0 {
		if args[i] == "-D" || args[i] == "-O" {
			i++
		}
		i++
	}
	var out []string
	for ; i < len(args); i++ {
		a := args[i]
		if a == "" || a[0] == '-' || a == "(" || a == "!" {
			break
		}
		out = append(out, a)
	}
	return out
}

// copyRefs reads cp, mv, install or ln: the sources get srcRole and the
// destination, or each file it receives when it is a directory, is
// written. ln's targets are only linked to, so srcRole is 0 for it.
func copyRefs(args []string, srcRole role) []fileRef {
	opts, ops := scanArgs(args, copySpec)
	dir := ""
	for _, o := range opts {
		if (o.name == "-t" || o.name == "--target-directory") && o.hasVal {
			dir = o.val
		}
	}
	var out []fileRef
	srcs := ops
	switch {
	case dir != "":
	case len(ops) == 1 && srcRole == 0:
		// ln with one operand links it into the working directory.
		dir = "."
	case len(ops) < 2:
		return refs(ops, srcRole)
	default:
		srcs, dir = ops[:len(ops)-1], ops[len(ops)-1]
		if !isDirLike(dir) && len(srcs) == 1 {
			out = append(out, fileRef{path: dir, role: roleWrite, srcs: []string{baseName(strings.TrimRight(srcs[0], "/"))}})
			if srcRole != 0 {
				out = append(out, fileRef{path: srcs[0], role: srcRole})
			}
			return out
		}
	}
	for _, s := range srcs {
		name := baseName(strings.TrimRight(s, "/"))
		out = append(out, fileRef{path: joinDir(dir, name), role: roleWrite, srcs: []string{name}})
		if srcRole != 0 {
			out = append(out, fileRef{path: s, role: srcRole})
		}
	}
	return out
}

// isDirLike reports a destination that is surely a directory: one written
// with a trailing slash, or the home or working directory.
func isDirLike(p string) bool {
	if strings.HasSuffix(p, "/") {
		return true
	}
	switch p {
	case "~", "$HOME", "${HOME}", ".", "..":
		return true
	}
	return false
}

func joinDir(dir, name string) string {
	return strings.TrimRight(dir, "/") + "/" + name
}

// tarRefs reads tar, including the old form whose first word is a cluster
// without a dash, as in tar czf out.tgz dir.
func tarRefs(args []string) []fileRef {
	_, out := tarRead(args)
	return out
}

// tarRead reads tar as tarRefs does, and also returns what it is told to
// do: 'c' to write an archive, 'x' to unpack one, 't' to list one, 0 when
// it does not say.
func tarRead(args []string) (mode byte, out []fileRef) {
	opts, ops := tarArgs(args)
	archive, dir := "", ""
	for _, o := range opts {
		switch o.name {
		case "-c", "--create", "-r", "--append", "-u", "--update":
			mode = 'c'
		case "-x", "--extract", "--get":
			mode = 'x'
		case "-t", "--list":
			mode = 't'
		case "-f", "--file":
			archive = o.val
		case "-C", "--directory":
			dir = o.val
		case "-T", "--files-from":
			out = append(out, fileRef{path: o.val, role: roleRead})
		}
	}
	switch mode {
	case 'c':
		if archive != "" && archive != "-" {
			out = append(out, fileRef{path: archive, role: roleWrite})
		}
		out = append(out, refs(ops, roleRead)...)
	case 'x':
		if archive != "" && archive != "-" {
			out = append(out, fileRef{path: archive, role: roleRead})
		}
		if dir != "" {
			out = append(out, fileRef{path: dir, role: roleWrite})
		}
	case 't':
		if archive != "" {
			out = append(out, fileRef{path: archive, role: roleRead})
		}
	}
	return mode, out
}

// tarArgs reads the arguments of tar, whose first word may be a cluster of
// options without a dash.
func tarArgs(args []string) ([]opt, []string) {
	if len(args) > 0 && args[0] != "" && args[0][0] != '-' && strings.Trim(args[0], "AcdrtuxzjJZvfpkhPSWOoaC") == "" {
		args = append([]string{"-" + args[0]}, args[1:]...)
	}
	return scanArgs(args, tarSpec)
}

// tarMembers is the files a tar that writes an archive is given, each read
// from the directory that the last -C before it names, as tar does; nil
// for a tar that unpacks or lists.
func tarMembers(args []string) []string {
	if mode, _ := tarRead(args); mode != 'c' {
		return nil
	}
	opts, ops := tarArgs(args)
	out := make([]string, 0, len(ops))
	dir := ""
	for i, o := range ops {
		for len(opts) > 0 && opts[0].before <= i {
			if (opts[0].name == "-C" || opts[0].name == "--directory") && opts[0].hasVal {
				// Each -C is read from where the one before it led.
				if d := opts[0].val; dir != "" && d != "" && strings.IndexByte("/~$", d[0]) < 0 {
					dir = joinDir(dir, d)
				} else {
					dir = d
				}
			}
			opts = opts[1:]
		}
		if dir != "" && o != "" && strings.IndexByte("/~$", o[0]) < 0 {
			o = joinDir(dir, o)
		}
		out = append(out, o)
	}
	return out
}

// interpreterRefs reads a shell or interpreter: code given on the command
// line is a layer of its own, and names no file here; otherwise the script
// and its arguments are read.
func interpreterRefs(v *view, b string) []fileRef {
	ws := make([]word, len(v.args))
	for i, a := range v.args {
		ws[i] = word{val: a, pos: i}
	}
	var ok bool
	var withArg string
	switch {
	case shells[b]:
		_, ok, _ = shellScript(ws)
		withArg = "oO"
	case isPython(b):
		_, ok, _ = pythonCode(ws)
		ok = ok || hasShortFlag(ws, 'm')
		withArg = "WX"
	case isPerl(b):
		_, ok, _ = perlCode(ws)
		withArg = "IMm"
		if ok {
			_, ops := scanArgs(v.args, optSpec{short: "eEIMm"})
			return refs(ops, perlRole(v.args))
		}
	case isNode(b):
		_, ok, _ = nodeCode(ws)
		withArg = "r"
	case isAppleScript(b):
		_, ok, _ = osaCode(ws)
		withArg = "ls"
	case isRuby(b):
		_, ok, _ = optionArg(ws, 'e', "", "ICEFrx")
		withArg = "ICEFrx"
	case isVersioned(b, "php"):
		_, ok, _ = optionArg(ws, 'r', "", "cdz")
		withArg = "cdz"
	}
	if ok {
		return nil
	}
	var out []fileRef
	for _, o := range operands(ws, withArg) {
		out = append(out, fileRef{path: o.val, role: roleRead})
	}
	return out
}

// perlRole is what perl does to the files a -e program reads: -i edits
// them in place. A cluster ends at a letter whose value is the rest of the
// word, as in -MList::Util.
func perlRole(args []string) role {
	for _, a := range args {
		if len(a) < 2 || a[0] != '-' || a[1] == '-' {
			continue
		}
		for j := 1; j < len(a) && strings.IndexByte("eEIMm", a[j]) < 0; j++ {
			if a[j] == 'i' {
				return roleRead | roleWrite
			}
		}
	}
	return roleRead
}
