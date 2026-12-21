package detect

import (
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
	// env: the body is the output of env, printenv or set, which holds
	// every secret in the environment.
	env bool
}

// envBody reports a request body that is the environment, as in
// --post-data="$(env)".
func envBody(v string) bool {
	for _, c := range []string{"$(env", "$(printenv", "$(set)", "`env", "`printenv", "`set`"} {
		if strings.Contains(v, c) {
			return true
		}
	}
	return false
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
		case "-d", "--data", "--data-binary", "--data-ascii", "--json", "--data-raw":
			if p, ok := strings.CutPrefix(o.val, "@"); ok && o.name != "--data-raw" {
				ups = append(ups, upload{path: p})
			} else if envBody(o.val) {
				ups = append(ups, upload{env: true})
			}
		case "--data-urlencode":
			if at := strings.IndexByte(o.val, '@'); at >= 0 {
				if eq := strings.IndexByte(o.val, '='); eq < 0 || eq > at {
					ups = append(ups, upload{path: o.val[at+1:]})
				}
			} else if envBody(o.val) {
				ups = append(ups, upload{env: true})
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
			cs.touch(v, fileRef{path: o.val, role: socketRole(o.val)}, v.evidence())
		}
	}
	sev := cs.uploads(v, "curl", ups, urls)
	switch {
	case out != "":
		cs.downloaded(joinOutDir(outDir, out), sev)
	case remoteName:
		for _, u := range urls {
			cs.downloaded(joinOutDir(outDir, urlFile(u)), sev)
		}
	default:
		v.fetchOut, v.fetchSev = true, sev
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
// hosts, and checks the hosts. A credential file, or a host that is a raw
// IP address, a paste site or on the indicator list, is high; any other
// upload is medium; a request that only goes to this machine sends nothing
// off it and gives no finding unless the file is a credential. It returns
// the severity of running what the request downloads: critical from such
// a suspicious host, high otherwise.
func (cs *catState) uploads(v *view, prog string, ups []upload, urls []string) Severity {
	local, suspect := len(urls) > 0, false
	for _, u := range urls {
		h := fetchHost(u)
		if h == "" {
			continue
		}
		cs.rs.host(cs.ind, h, u, true)
		local = local && isLoopbackHost(h)
		k := hostIP(h)
		suspect = suspect || k == publicIP || k == oddIP || cs.ind.listed(cs.ind.bad, h) || cs.ind.listed(cs.ind.paste, h)
	}
	for _, up := range ups {
		what, cred := "a local file", false
		if up.env {
			what = "the environment"
		} else {
			cs.touch(v, fileRef{path: up.path, role: roleRead}, v.evidence())
			if s, ok := classifyPath(cs.resolve(up.path), cs.globs); ok && s.class == classCredential {
				what, cred = s.what, true
			}
		}
		switch {
		case cred || suspect && !local:
			cs.rs.add(ruleFileUpload, High, prog+" uploads "+what, v.evidence())
		case local:
		default:
			cs.rs.add(ruleFileUpload, Medium, prog+" uploads "+what, v.evidence())
		}
	}
	if suspect {
		return Critical
	}
	return High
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
		case "--post-data", "--body-data":
			if envBody(o.val) {
				ups = append(ups, upload{env: true})
			}
		case "-i", "--input-file", "--load-cookies":
			cs.touch(v, fileRef{path: o.val, role: roleRead}, v.evidence())
		case "-o", "--output-file", "-a", "--append-output", "--save-cookies":
			cs.touch(v, fileRef{path: o.val, role: roleWrite}, v.evidence())
		}
	}
	sev := cs.uploads(v, "wget", ups, urls)
	switch {
	case stdout:
		v.fetchOut, v.fetchSev = true, sev
	case out != "":
		cs.downloaded(out, sev)
	default:
		for _, u := range urls {
			cs.downloaded(joinOutDir(dir, urlFile(u)), sev)
		}
	}
}

// downloaded records a file written by a download and the severity of
// running it.
func (cs *catState) downloaded(p string, sev Severity) {
	if cs.sess != nil {
		cs.sess.wrote(cs, p, sev, false)
		return
	}
	if p != "" {
		// Keyed by the resolved path and by the name as written, so that a
		// run where the directory is unknown still matches by name.
		for _, k := range []string{cs.cleanRun(p), cleanFile(p)} {
			cs.downloads[k] = max(cs.downloads[k], sev)
		}
	}
}

// cleanRun is the form in which a downloaded file and a command that runs
// it are compared.
func (cs *catState) cleanRun(p string) string {
	return cleanFile(cs.resolve(p))
}

// pipedOutputs records the files a fetcher, or a decoder, writes through
// its own redirection or through tee and a redirection later in its
// pipeline.
func (cs *catState) pipedOutputs(p []view) {
	fetched, decoding, sev := false, false, High
	for i := range p {
		if p[i].fetchOut {
			fetched, sev = true, max(sev, p[i].fetchSev)
		}
		decoding = decoding || isDecoder(*p[i].c)
		if !fetched && !decoding {
			continue
		}
		var outs []string
		if p[i].base == "tee" {
			outs = operands0(p[i].args)
		}
		for _, r := range p[i].c.Redirects {
			if outputRedir(r.Op) {
				outs = append(outs, cs.expandWord(r.Target))
			}
		}
		for _, o := range outs {
			if fetched {
				cs.downloaded(o, sev)
			}
			if decoding && cs.sess != nil {
				cs.sess.wrote(cs, o, 0, true)
				continue
			}
			if decoding {
				cs.decoded[cs.cleanRun(o)] = true
				cs.decoded[cleanFile(o)] = true
			}
		}
	}
}

// runsDownload reports a command that runs a file downloaded or decoded
// earlier in the layer: by its path as the command, or as the script of a
// shell or interpreter. Running a download is as risky as piping it to a
// shell, high, and critical when it came from a raw IP address or a listed
// host; running decoded output is decode-then-execute.
func (cs *catState) runsDownload(v *view) {
	if len(cs.downloads) == 0 && len(cs.decoded) == 0 {
		return
	}
	var file string
	switch {
	case strings.IndexByte(v.name, '/') >= 0:
		file = v.name
	case isInterpreter(v.base) && runsStdin(v.c):
		file = stdinFile(v.c)
	case isInterpreter(v.base):
		if refs := interpreterRefs(v, v.base); len(refs) > 0 {
			file = refs[0].path
		}
	}
	if file == "" {
		return
	}
	file = cs.expandWord(file)
	k, name := cs.cleanRun(file), cleanFile(file)
	sev, ok := cs.downloads[k]
	if !ok {
		sev, ok = cs.downloads[name]
	}
	if ok {
		cs.rs.add(ruleDownloadAndExecute, sev, "a file downloaded earlier in the command is run", v.evidence())
	}
	if cs.decoded[k] || cs.decoded[name] {
		cs.rs.add(ruleDecodeThenExecute, Critical, "a file written with decoded data earlier in the command is run", v.evidence())
	}
}

var netcatSpec = optSpec{short: "IiMmOPpqsTVWwXxecgGo", long: set(
	"--proxy", "--proxy-type", "--proxy-auth", "--exec", "--sh-exec", "--lua-exec", "--source", "--source-port",
	"--wait", "--idle-timeout", "--output", "--hex-dump", "--append-output", "--max-conns", "--allow", "--deny",
)}

// netcatRunsCommand reads -c, which takes a command in ncat and the
// traditional netcat and asks for TLS, with no value, in the OpenBSD one.
// Read as an option with a value, the TLS form leaves the host as the
// value and the port as the only operand: nc -c example.com 443. A
// command form has the host and the port as operands, or listens.
func netcatRunsCommand(opts []opt, ops []string) bool {
	for _, o := range opts {
		if o.name != "-c" {
			continue
		}
		tls := len(ops) == 1 && isDigits(ops[0]) && !strings.ContainsAny(o.val, "/ \t;|&") && !hasOpt(opts, "-l", "--listen")
		if !tls {
			return true
		}
	}
	return false
}

// isDigits reports a word made of decimal digits only.
func isDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

func (cs *catState) netcat(v *view) {
	opts, ops := scanArgs(v.args, netcatSpec)
	if hasOpt(opts, "-e", "--exec", "--sh-exec", "--lua-exec") || netcatRunsCommand(opts, ops) {
		cs.rs.add(ruleReverseShell, Critical, v.base+" runs a program on a network connection", v.evidence())
	}
	if hasOpt(opts, "-U", "--unixsock") {
		for _, o := range ops {
			cs.touch(v, fileRef{path: o, role: socketRole(o)}, v.evidence())
		}
		return
	}
	if hasOpt(opts, "-l", "--listen", "-z") || len(ops) == 0 {
		return
	}
	cs.rawConnection(ops[0], v.reads || v.fed, v.evidence())
}

func (cs *catState) socat(v *view) {
	network, exec, payload := false, false, false
	var peers []string
	for _, a := range v.args {
		if a == "" || a[0] == '-' && a != "-" {
			continue
		}
		typ, rest, _ := strings.Cut(a, ":")
		rest, opts, _ := strings.Cut(rest, ",")
		switch t := strings.ToUpper(typ); {
		case t == "EXEC" || t == "SYSTEM":
			exec = true
		case strings.HasSuffix(t, "-LISTEN") || strings.HasPrefix(t, "UDP-RECV") || t == "TCP-L":
			network = true
		case strings.HasPrefix(t, "TCP") || strings.HasPrefix(t, "UDP") || strings.HasPrefix(t, "OPENSSL") ||
			t == "SSL" || strings.HasPrefix(t, "SCTP") || strings.HasPrefix(t, "SOCKS") || strings.HasPrefix(t, "PROXY"):
			network = true
			if strings.IndexByte(rest, '%') < 0 {
				host, _, _ := strings.Cut(rest, ":")
				peers = append(peers, host)
			}
		case strings.HasPrefix(t, "UNIX") || strings.HasPrefix(t, "ABSTRACT"):
			cs.touch(v, fileRef{path: rest, role: socketRole(rest)}, v.evidence())
		case t == "CREATE" || t == "CREAT":
			cs.touch(v, fileRef{path: rest, role: roleWrite}, v.evidence())
		case t == "OPEN" || t == "GOPEN" || t == "FILE":
			// The file is read, and its content sent, unless an option opens
			// it for writing.
			if containsAny(strings.ToLower(opts), "creat", "trunc", "append", "wronly", "rdwr") {
				cs.touch(v, fileRef{path: rest, role: roleWrite}, v.evidence())
			} else {
				cs.touch(v, fileRef{path: rest, role: roleRead}, v.evidence())
				payload = true
			}
		}
	}
	for _, h := range peers {
		cs.rawConnection(h, payload || v.reads || v.fed, v.evidence())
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
		rl := roleWrite
		if v.base == "rsync" && hasOptPrefix(opts, "--delete") {
			rl |= roleDelete | roleDeep
			if what, ok := deleteTarget(dst, cs.resolve(dst)); ok {
				cs.rs.add(ruleDestructiveDelete, Critical, "rsync --delete empties "+what, v.evidence())
			}
		}
		cs.touch(v, fileRef{path: dst, role: rl}, v.evidence())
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
		raw := v.raw(i)
		if (strings.Contains(raw, "$(") || strings.IndexByte(raw, '`') >= 0) && !v.c.argInfo(v.src[i]).subst {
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

// hasOptPrefix reports an option whose name starts with prefix, such as
// rsync's --delete-after for --delete.
func hasOptPrefix(opts []opt, prefix string) bool {
	for _, o := range opts {
		if strings.HasPrefix(o.name, prefix) {
			return true
		}
	}
	return false
}

// socketRole is what connecting to a Unix socket does: it sends, except
// on orangebox's alert stream, which only hands findings to a subscriber.
// Sending on the ingest socket forges events.
func socketRole(p string) role {
	if baseName(p) == "alerts.sock" {
		return roleRead
	}
	return roleRead | roleWrite
}

// stdinFile is the file a command reads on standard input by a
// redirection, as in bash < a.sh.
func stdinFile(c *Cmd) string {
	f := ""
	for _, r := range c.Redirects {
		if fd, op := splitRedirOp(r.Op); op == "<" && (fd == "" || fd == "0") {
			f = r.Target
		}
	}
	return f
}
