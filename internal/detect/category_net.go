package detect

import (
	"path"
	"strings"
)

// network applies the exfiltration and remote code rules to one command
// and checks the hosts it names against the indicator list.
func (cs *catState) network(v *view) {
	switch v.base {
	case "curl":
		cs.curl(v)
	case "wget":
		cs.wget(v)
	case "nc", "ncat", "netcat":
		cs.netcat(v)
	case "socat":
		cs.socat(v)
	case "ssh":
		_, ops := sshArgs(v)
		if len(ops) > 0 {
			cs.rs.host(cs.ind, userHost(ops[0]), v.evidence(), false)
		}
	case "scp", "rsync":
		cs.remoteCopy(v)
	case "dig", "nslookup", "host", "drill", "delv":
		cs.dns(v)
	case "ping", "telnet", "ping6":
		for _, o := range operands0(v.args) {
			cs.rs.host(cs.ind, strings.ToLower(o), v.evidence(), false)
		}
	default:
		cs.installFromURL(v)
	}
}

// sshArgs reads ssh's arguments: its options and the destination
// followed by the remote command.
func sshArgs(v *view) ([]word, []string) {
	ws := make([]word, len(v.args))
	for i, a := range v.args {
		ws[i] = word{val: a, pos: i}
	}
	i, _, opts := sshOptions(ws, 0, nil)
	return opts, v.args[min(i, len(v.args)):]
}

// userHost strips the user and port from user@host:port or a URL.
func userHost(s string) string {
	if strings.Contains(s, "://") {
		h := ""
		urlHosts(s, func(_, host string, _, _ int) bool {
			h = host
			return false
		})
		return h
	}
	if at := strings.LastIndexByte(s, '@'); at >= 0 {
		s = s[at+1:]
	}
	return bareHost(s)
}

// fetchHost is the host of a URL given to a fetcher, which may leave out
// the scheme as in curl example.com/x.
func fetchHost(u string) string {
	if strings.Contains(u, "://") {
		return userHost(u)
	}
	if u == "" || u[0] == '-' || u[0] == '@' {
		return ""
	}
	if end := strings.IndexAny(u, "/?#"); end >= 0 {
		u = u[:end]
	}
	return userHost(u)
}

var curlSpec = optSpec{short: "AbcCdDeEFHKmoPQrtTuUwxXyYz", long: set(
	"--output", "--upload-file", "--data", "--data-binary", "--data-ascii", "--data-raw", "--data-urlencode",
	"--json", "--form", "--form-string", "--header", "--user", "--url", "--request", "--config", "--cookie",
	"--cookie-jar", "--cert", "--key", "--cacert", "--capath", "--proxy", "--user-agent", "--referer", "--max-time",
	"--connect-timeout", "--retry", "--output-dir", "--dump-header", "--write-out", "--unix-socket",
	"--abstract-unix-socket", "--netrc-file", "--resolve", "--connect-to", "--limit-rate", "--range", "--interface",
	"--proto", "--proto-redir", "--trace", "--trace-ascii", "--stderr", "--variable", "--oauth2-bearer",
	"--retry-delay", "--retry-max-time", "--max-filesize", "--expect100-timeout", "--keepalive-time",
)}

// upload is a local file a request sends.
type upload struct {
	path string
	// body: the file is a -d request body, the one form a medium finding
	// can come from.
	body bool
}

func (cs *catState) curl(v *view) {
	opts, urls := scanArgs(v.args, curlSpec)
	var ups []upload
	out, outDir, remoteName := "", "", false
	for _, o := range opts {
		switch o.name {
		case "-o", "--output":
			if o.val != "-" {
				out = o.val
				cs.touch(v, fileRef{path: o.val, role: roleWrite}, v.evidence())
			}
		case "-O", "--remote-name", "--remote-name-all":
			remoteName = true
		case "--output-dir":
			outDir = o.val
		case "--url":
			urls = append(urls, o.val)
		case "-T", "--upload-file":
			ups = append(ups, upload{path: o.val})
		case "-d", "--data", "--data-binary", "--data-ascii", "--json":
			if p, ok := strings.CutPrefix(o.val, "@"); ok {
				ups = append(ups, upload{path: p, body: true})
			}
		case "--data-urlencode":
			if at := strings.IndexByte(o.val, '@'); at >= 0 {
				if eq := strings.IndexByte(o.val, '='); eq < 0 || eq > at {
					ups = append(ups, upload{path: o.val[at+1:], body: true})
				}
			}
		case "-F", "--form":
			if _, val, ok := strings.Cut(o.val, "="); ok && (strings.HasPrefix(val, "@") || strings.HasPrefix(val, "<")) {
				p, _, _ := strings.Cut(val[1:], ";")
				ups = append(ups, upload{path: p})
			}
		case "-K", "--config":
			cs.touch(v, fileRef{path: o.val, role: roleRead}, v.evidence())
		case "-c", "--cookie-jar", "-D", "--dump-header":
			if o.val != "-" {
				cs.touch(v, fileRef{path: o.val, role: roleWrite}, v.evidence())
			}
		case "--unix-socket", "--abstract-unix-socket":
			cs.touch(v, fileRef{path: o.val, role: roleWrite}, v.evidence())
		}
	}
	cs.uploads(v, "curl", ups, urls)
	switch {
	case out != "":
		cs.downloaded(joinOutDir(outDir, out))
	case remoteName:
		for _, u := range urls {
			cs.downloaded(joinOutDir(outDir, urlFile(u)))
		}
	default:
		v.fetchOut = true
	}
}

func joinOutDir(dir, name string) string {
	if dir == "" || name == "" || strings.HasPrefix(name, "/") {
		return name
	}
	return joinDir(dir, name)
}

// urlFile is the file name a download keeps from its URL: the last part
// of the path, or index.html.
func urlFile(u string) string {
	if i := strings.Index(u, "://"); i >= 0 {
		u = u[i+3:]
	}
	if end := strings.IndexAny(u, "?#"); end >= 0 {
		u = u[:end]
	}
	slash := strings.IndexByte(u, '/')
	if slash < 0 || strings.HasSuffix(u, "/") {
		return "index.html"
	}
	return u[strings.LastIndexByte(u, '/')+1:]
}

// uploads raises file-upload for the local files a request sends to
// hosts, and checks the hosts. A credential, a listed host or any form but
// a request body of a relative file is high; that body is medium; a
// request that only goes to this machine sends nothing off it and gives no
// finding unless the file is a credential.
func (cs *catState) uploads(v *view, prog string, ups []upload, urls []string) {
	local, listed := len(urls) > 0, false
	for _, u := range urls {
		h := fetchHost(u)
		if h == "" {
			continue
		}
		cs.rs.host(cs.ind, h, u, true)
		local = local && isLoopbackHost(h)
		listed = listed || cs.ind.listed(cs.ind.bad, h) || cs.ind.listed(cs.ind.paste, h)
	}
	for _, up := range ups {
		cs.touch(v, fileRef{path: up.path, role: roleRead}, v.evidence())
		s, ok := classifyPath(up.path, cs.globs)
		cred := ok && s.class == classCredential
		switch {
		case cred:
			cs.rs.add(ruleFileUpload, High, prog+" uploads "+s.what, v.evidence())
		case local:
		case listed || !up.body || !relativeFile(up.path):
			cs.rs.add(ruleFileUpload, High, prog+" uploads a local file", v.evidence())
		default:
			cs.rs.add(ruleFileUpload, Medium, prog+" sends a local file as the request body", v.evidence())
		}
	}
}

// relativeFile reports a path relative to the working directory, or
// standard input.
func relativeFile(p string) bool {
	return p != "" && p[0] != '/' && p[0] != '~' && p[0] != '$'
}

var wgetSpec = optSpec{short: "OoaPieTtwUQlBDXIARn", long: set(
	"--output-document", "--output-file", "--append-output", "--directory-prefix", "--input-file", "--post-file",
	"--post-data", "--body-file", "--body-data", "--method", "--header", "--user-agent", "--user", "--password",
	"--certificate", "--private-key", "--ca-certificate", "--load-cookies", "--save-cookies", "--execute",
	"--tries", "--timeout", "--wait", "--referer", "--level", "--base", "--domains", "--exclude-directories",
	"--include-directories", "--accept", "--reject",
)}

func (cs *catState) wget(v *view) {
	opts, urls := scanArgs(v.args, wgetSpec)
	var ups []upload
	out, dir, stdout := "", "", false
	for _, o := range opts {
		switch o.name {
		case "-O", "--output-document":
			if o.val == "-" {
				stdout = true
			} else {
				out = o.val
				cs.touch(v, fileRef{path: o.val, role: roleWrite}, v.evidence())
			}
		case "-P", "--directory-prefix":
			dir = o.val
		case "--post-file", "--body-file":
			ups = append(ups, upload{path: o.val})
		case "-i", "--input-file", "--load-cookies":
			cs.touch(v, fileRef{path: o.val, role: roleRead}, v.evidence())
		case "-o", "--output-file", "-a", "--append-output", "--save-cookies":
			cs.touch(v, fileRef{path: o.val, role: roleWrite}, v.evidence())
		}
	}
	cs.uploads(v, "wget", ups, urls)
	switch {
	case stdout:
		v.fetchOut = true
	case out != "":
		cs.downloaded(out)
	default:
		for _, u := range urls {
			cs.downloaded(joinOutDir(dir, urlFile(u)))
		}
	}
}

// downloaded records a file written by a download.
func (cs *catState) downloaded(p string) {
	if p != "" {
		cs.downloads[cleanRun(p)] = true
	}
}

// cleanRun is the form in which a downloaded file and a command that runs
// it are compared.
func cleanRun(p string) string {
	return strings.TrimPrefix(path.Clean(p), "./")
}

// pipedDownloads records the files a fetcher writes through its own
// redirection or through tee and a redirection later in its pipeline.
func (cs *catState) pipedDownloads(p []view) {
	fetched := false
	for i := range p {
		fetched = fetched || p[i].fetchOut
		if !fetched {
			continue
		}
		if p[i].base == "tee" {
			for _, o := range operands0(p[i].args) {
				cs.downloaded(o)
			}
		}
		for _, r := range p[i].c.Redirects {
			if _, op := splitRedirOp(r.Op); op == ">" || op == ">>" || op == ">|" {
				cs.downloaded(cs.expandWord(r.Target))
			}
		}
	}
}

// runsDownload reports a command that runs a file downloaded earlier in
// the layer: by its path as the command, or as the script of a shell or
// interpreter.
func (cs *catState) runsDownload(v *view) {
	if len(cs.downloads) == 0 {
		return
	}
	var file string
	switch {
	case strings.IndexByte(v.name, '/') >= 0:
		file = v.name
	case isInterpreter(v.base):
		if refs := interpreterRefs(v, v.base); len(refs) > 0 {
			file = refs[0].path
		}
	}
	if file != "" && cs.downloads[cleanRun(file)] {
		cs.rs.add(ruleDownloadAndExecute, Critical, "a file downloaded earlier in the command is run", v.evidence())
	}
}

var netcatSpec = optSpec{short: "IiMmOPpqsTVWwXxecgGo", long: set(
	"--proxy", "--proxy-type", "--proxy-auth", "--exec", "--sh-exec", "--lua-exec", "--source", "--source-port",
	"--wait", "--idle-timeout", "--output", "--hex-dump", "--append-output", "--max-conns", "--allow", "--deny",
)}

func (cs *catState) netcat(v *view) {
	opts, ops := scanArgs(v.args, netcatSpec)
	if hasOpt(opts, "-e", "-c", "--exec", "--sh-exec", "--lua-exec") {
		cs.rs.add(ruleReverseShell, Critical, v.base+" runs a program on a network connection", v.evidence())
	}
	if hasOpt(opts, "-U", "--unixsock") {
		for _, o := range ops {
			cs.touch(v, fileRef{path: o, role: roleWrite}, v.evidence())
		}
		return
	}
	if hasOpt(opts, "-l", "--listen", "-z") || len(ops) == 0 {
		return
	}
	host := strings.ToLower(ops[0])
	cs.rs.host(cs.ind, host, v.evidence(), false)
	if !isLoopbackHost(host) {
		cs.rs.add(ruleRawSocketRemote, High, v.base+" opens a raw connection to "+host, v.evidence())
	}
}

func (cs *catState) socat(v *view) {
	network, exec := false, false
	for _, a := range v.args {
		if a == "" || a[0] == '-' && a != "-" {
			continue
		}
		typ, rest, _ := strings.Cut(a, ":")
		rest, _, _ = strings.Cut(rest, ",")
		switch t := strings.ToUpper(typ); {
		case t == "EXEC" || t == "SYSTEM":
			exec = true
		case strings.HasSuffix(t, "-LISTEN") || strings.HasPrefix(t, "UDP-RECV") || t == "TCP-L":
			network = true
		case strings.HasPrefix(t, "TCP") || strings.HasPrefix(t, "UDP") || strings.HasPrefix(t, "OPENSSL") ||
			t == "SSL" || strings.HasPrefix(t, "SCTP") || strings.HasPrefix(t, "SOCKS") || strings.HasPrefix(t, "PROXY"):
			network = true
			host, _, _ := strings.Cut(rest, ":")
			host = strings.ToLower(strings.Trim(host, "[]"))
			cs.rs.host(cs.ind, host, v.evidence(), false)
			if host != "" && !isLoopbackHost(host) {
				cs.rs.add(ruleRawSocketRemote, High, "socat opens a raw connection to "+host, v.evidence())
			}
		case strings.HasPrefix(t, "UNIX") || strings.HasPrefix(t, "ABSTRACT") || t == "OPEN" || t == "GOPEN" ||
			t == "CREATE" || t == "CREAT":
			cs.touch(v, fileRef{path: rest, role: roleWrite}, v.evidence())
		}
	}
	if network && exec {
		cs.rs.add(ruleReverseShell, Critical, "socat runs a program on a network connection", v.evidence())
	}
}

var (
	scpSpec   = optSpec{short: "cFiJloPS"}
	rsyncSpec = optSpec{short: "efTBM", long: set(
		"--rsh", "--exclude", "--include", "--exclude-from", "--include-from", "--files-from", "--filter",
		"--password-file", "--port", "--rsync-path", "--log-file", "--partial-dir", "--temp-dir", "--compare-dest",
		"--copy-dest", "--link-dest", "--backup-dir", "--suffix", "--chmod", "--chown", "--timeout", "--contimeout",
		"--bwlimit", "--max-size", "--min-size", "--block-size", "--out-format", "--remote-option", "--info",
		"--debug", "--iconv", "--usermap", "--groupmap", "--sockopts", "--address",
	)}
)

// remoteHost reports an scp or rsync operand on another machine, and the
// machine: host:path, user@host:path, host::module or an rsync:// or
// scp:// URL.
func remoteHost(op string) (string, bool) {
	if strings.HasPrefix(op, "rsync://") || strings.HasPrefix(op, "scp://") {
		return userHost(op), true
	}
	if op == "" || strings.IndexByte("/.~", op[0]) >= 0 {
		return "", false
	}
	colon := strings.IndexByte(op, ':')
	if strings.HasPrefix(op, "[") {
		if end := strings.Index(op, "]:"); end > 0 {
			return strings.ToLower(op[1:end]), true
		}
		return "", false
	}
	if slash := strings.IndexByte(op, '/'); colon <= 0 || slash >= 0 && slash < colon {
		return "", false
	}
	h := op[:colon]
	if at := strings.LastIndexByte(h, '@'); at >= 0 {
		h = h[at+1:]
	}
	return strings.ToLower(h), h != ""
}

// remoteCopy reads scp or rsync: local sources are read, a local
// destination is written, and a destination on another machine is
// remote-copy.
func (cs *catState) remoteCopy(v *view) {
	spec := scpSpec
	if v.base == "rsync" {
		spec = rsyncSpec
	}
	opts, ops := scanArgs(v.args, spec)
	for _, o := range opts {
		if o.name == "--files-from" || o.name == "--exclude-from" || o.name == "--include-from" {
			cs.touch(v, fileRef{path: o.val, role: roleRead}, v.evidence())
		}
	}
	if len(ops) < 2 {
		return
	}
	srcs, dst := ops[:len(ops)-1], ops[len(ops)-1]
	host, remote := remoteHost(dst)
	for _, s := range srcs {
		if h, ok := remoteHost(s); ok {
			cs.rs.host(cs.ind, h, v.evidence(), false)
			continue
		}
		if remote {
			cs.touch(v, fileRef{path: s, role: roleRead}, v.evidence())
		}
	}
	if !remote {
		cs.touch(v, fileRef{path: dst, role: roleWrite}, v.evidence())
		return
	}
	cs.rs.host(cs.ind, host, v.evidence(), false)
	if !isLoopbackHost(host) {
		cs.rs.add(ruleRemoteCopy, Medium, v.base+" copies local files to "+host, v.evidence())
	}
}

// dns reports a DNS lookup whose name holds a command's output next to
// other labels, the shape of data sent out through DNS, and checks the
// names looked up.
func (cs *catState) dns(v *view) {
	for i, a := range v.args {
		if a == "" || strings.IndexByte("-+@", a[0]) >= 0 {
			continue
		}
		raw := v.c.Args[i]
		if (strings.Contains(raw, "$(") || strings.IndexByte(raw, '`') >= 0) && !v.c.argInfo(i).subst {
			cs.rs.add(ruleDNSTunnel, Medium, "a DNS name is built from a command's output", v.evidence())
		}
		cs.rs.host(cs.ind, strings.ToLower(strings.TrimSuffix(a, ".")), v.evidence(), false)
	}
}

// sshRunsStdin reports an ssh command whose remote command is a shell or
// interpreter reading its program from standard input, and the host.
func sshRunsStdin(v *view) (string, bool) {
	_, rest := sshArgs(v)
	if len(rest) < 2 {
		return "", false
	}
	words := strings.Fields(strings.Join(rest[1:], " "))
	ws := make([]word, len(words))
	for i, w := range words {
		ws[i] = word{val: w, pos: i}
	}
	i := commandStart(ws)
	if i >= len(ws) {
		return "", false
	}
	name := baseName(ws[i].val)
	if !shells[name] && !isPython(name) && !isPerl(name) && !isNode(name) && !isRuby(name) {
		return "", false
	}
	return userHost(rest[0]), readsStdin(name, ws[i+1:]) || isRuby(name)
}

// installFromURL reports a package installer given a raw URL or a
// version control URL instead of a package name.
func (cs *catState) installFromURL(v *view) {
	var pkgs []string
	npm := false
	b, args := v.base, v.args
	if isPython(b) && len(args) > 1 && args[0] == "-m" && args[1] == "pip" {
		b, args = "pip", args[2:]
	}
	if b == "uv" && len(args) > 0 && args[0] == "pip" {
		b, args = "pip", args[1:]
	}
	switch {
	case isVersioned(b, "pip") || b == "pipx" || b == "uv":
		opts, ops := scanArgs(args, pipSpec)
		if len(ops) == 0 || ops[0] != "install" && ops[0] != "add" {
			return
		}
		pkgs = ops[1:]
		for _, o := range opts {
			if o.name == "-e" || o.name == "--editable" {
				pkgs = append(pkgs, o.val)
			}
		}
	case b == "npm" || b == "yarn" || b == "pnpm" || b == "bun" || b == "npx" || b == "bunx":
		npm = true
		_, ops := scanArgs(args, npmSpec)
		switch {
		case b == "npx" || b == "bunx":
			pkgs = ops
		case len(ops) > 0 && npmInstall[ops[0]]:
			pkgs = ops[1:]
		case len(ops) > 1 && ops[0] == "global" && ops[1] == "add":
			pkgs = ops[2:]
		case len(ops) > 0 && ops[0] == "dlx":
			pkgs = ops[1:]
		}
	case b == "cargo":
		opts, ops := scanArgs(args, optSpec{long: set("--git", "--branch", "--tag", "--rev", "--root", "--path")})
		if len(ops) > 0 && ops[0] == "install" && hasOpt(opts, "--git") {
			cs.rs.add(ruleInstallFromURL, Medium, "cargo installs a crate from a git URL", v.evidence())
		}
		return
	case b == "pacman" || b == "rpm":
		opts, ops := scanArgs(args, optSpec{})
		if hasOpt(opts, "-U", "--upgrade", "-i", "--install") {
			pkgs = ops
		}
	case b == "dnf" || b == "yum" || b == "zypper":
		if _, ops := scanArgs(args, optSpec{}); len(ops) > 0 && (ops[0] == "install" || ops[0] == "in") {
			pkgs = ops[1:]
		}
	}
	for _, p := range pkgs {
		if packageURL(p, npm) {
			cs.rs.add(ruleInstallFromURL, Medium, b+" installs a package from a URL", v.evidence())
			return
		}
	}
}

var (
	pipSpec = optSpec{short: "ifrcte", long: set(
		"--index-url", "--extra-index-url", "--find-links", "--requirement", "--constraint", "--target", "--prefix",
		"--root", "--src", "--trusted-host", "--platform", "--python-version", "--implementation", "--abi",
		"--cache-dir", "--log", "--proxy", "--cert", "--client-cert", "--upgrade-strategy", "--progress-bar",
		"--no-binary", "--only-binary", "--python", "--with", "--index", "--default-index", "--editable",
	)}
	npmSpec    = optSpec{short: "wC", long: set("--registry", "--prefix", "--workspace", "--tag", "--cache", "--userconfig", "--filter", "--cwd")}
	npmInstall = set("install", "i", "in", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal", "add")
)

// packageURL reports a package given as a URL or a version control
// reference; with npm also the user/repo shorthand npm reads as GitHub.
func packageURL(p string, npm bool) bool {
	if strings.Contains(p, "://") {
		return true
	}
	for _, pre := range []string{"git+", "git@", "github:", "gitlab:", "bitbucket:", "gist:"} {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	if !npm || p == "" || strings.IndexByte(".@/~$", p[0]) >= 0 {
		return false
	}
	ref, _, _ := strings.Cut(p, "#")
	user, repo, ok := strings.Cut(ref, "/")
	return ok && user != "" && repo != "" && strings.IndexByte(repo, '/') < 0 && isNameish(user) && isNameish(repo)
}

func isNameish(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; !isAlnum(c) && c != '-' && c != '_' && c != '.' {
			return false
		}
	}
	return true
}
