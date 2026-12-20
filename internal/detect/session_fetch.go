package detect

import (
	"strings"
)

// hostSeverity is the severity of running what was fetched from host:
// critical for a raw IP address, a paste site or a listed host.
func hostSeverity(cs *catState, host string) Severity {
	if k := hostIP(host); k == publicIP || k == oddIP || cs.ind.listed(cs.ind.bad, host) || cs.ind.listed(cs.ind.paste, host) {
		return Critical
	}
	return High
}

// systemPrefixes are directories that are never a download as a whole,
// whatever is unpacked into them.
var systemPrefixes = set("/usr", "/usr/local", "/opt", "/etc", "/var", "/bin", "/sbin", "/lib", "/lib64", "/lib32", "/tmp", "/home", "/srv")

// mkdir records that a command made the directory p, read in dir: a
// download unpacked into it later is a download of the directory.
func (w *walk) mkdir(dir, p string) {
	k := fileKey(dir, p)
	if k == "" || w.inspect || systemPrefixes[k] {
		return
	}
	if ss := w.session(); ss != nil && ss.files[k] != nil {
		return
	}
	t := &tracked{key: k, made: true}
	t.wrote(w.seq)
	w.record(t)
}

// downloadDir records the directory p, read in dir, as filled by a
// download, when a command of the session made it. A directory that was
// there, the working directory and the system's own are not downloads
// because something was unpacked into them: running a file under such a
// one is told once, at low, as for a clone. From a raw IP address, a
// paste site or a listed host, which sev says by being critical, any
// directory the download went into is one, and running a file under it
// is critical. seqs are the entries of the download, when it is not this
// one.
func (w *walk) downloadDir(dir, p string, sev Severity, seqs []uint64) {
	k := fileKey(dir, p)
	// The root and the home directory are no one file, but from such a
	// source they are directories a download went into like any other.
	if c := cleanFile(p); k == "" && sev == Critical && (c == "/" || c == "~") {
		k = c
	}
	if k == "" || w.inspect {
		return
	}
	if sev < Critical {
		ss := w.session()
		if ss == nil || systemPrefixes[k] || k == dir {
			return
		}
		if old := ss.files[k]; old == nil || !old.made {
			return
		}
	}
	w.filled(k, sev, seqs)
}

// filled records the key k as a directory a download was unpacked or
// copied into, loud when the source makes running what it holds critical.
func (w *walk) filled(k string, sev Severity, seqs []uint64) {
	w.cloned(k, sev, seqs).loud = sev == Critical
}

// cloned records the key k as a directory a download made.
func (w *walk) cloned(k string, sev Severity, seqs []uint64) *tracked {
	if sev < Critical {
		sev = Low
	}
	t := &tracked{key: k, downloaded: true, dlSev: sev, dir: true, seqs: append([]uint64(nil), seqs...)}
	if len(seqs) == 0 {
		t.wrote(w.seq)
	}
	w.record(t)
	return t
}

// download records the file p, read in dir, as written by a download, and
// the severity of running it. dir says p may be a directory the download
// filled.
func (w *walk) download(dir, p string, sev Severity, isDir bool) {
	k := fileKey(dir, p)
	if k == "" || devicePath(k) || w.inspect {
		return
	}
	t := &tracked{key: k, downloaded: true, dlSev: sev, dir: isDir}
	t.wrote(w.seq)
	w.record(t)
}

// wrote records a file the category rules' tracker saw written: by a
// download, at the severity of running it, or with decoder output.
func (w *walk) wrote(cs *catState, p string, sev Severity, decoded bool) {
	if !decoded {
		w.download(cs.cwd, p, sev, false)
		return
	}
	k := fileKey(cs.cwd, p)
	if k == "" || devicePath(k) || w.inspect {
		return
	}
	t := &tracked{key: k, decoded: true}
	t.wrote(w.seq)
	w.record(t)
}

var (
	gitCloneSpec = optSpec{short: "boucj", long: set(
		"--branch", "--origin", "--upload-pack", "--config", "--jobs", "--depth", "--reference", "--reference-if-able",
		"--separate-git-dir", "--template", "--filter", "--shallow-since", "--shallow-exclude", "--server-option",
		"--bundle-uri", "--revision", "--ref-format",
	)}
	hgCloneSpec = optSpec{short: "ubre", long: set("--updaterev", "--rev", "--branch", "--ssh", "--remotecmd", "--config")}
	svnSpec     = optSpec{short: "r", long: set("--revision", "--depth", "--username", "--password", "--config-dir", "--config-option")}
)

// clone records the directory a clone of another machine's repository
// fills: git clone, hg clone, svn checkout. Running something under it is
// told once, at low: it is what a clone is for. From a raw IP address, a
// paste site or a listed host it is critical.
func (w *walk) clone(cs *catState, v *view) {
	var ops []string
	switch v.base {
	case "git":
		sub, rest := gitSub(v.args)
		if sub != "clone" {
			return
		}
		_, ops = scanArgs(rest, gitCloneSpec)
	case "hg":
		if _, ops = scanArgs(v.args, hgCloneSpec); len(ops) == 0 || ops[0] != "clone" {
			return
		}
		ops = ops[1:]
	case "svn":
		if _, ops = scanArgs(v.args, svnSpec); len(ops) == 0 || ops[0] != "checkout" && ops[0] != "co" {
			return
		}
		ops = ops[1:]
	}
	if len(ops) == 0 {
		return
	}
	host := ""
	if strings.Contains(ops[0], "://") {
		host = userHost(ops[0])
	} else {
		host, _ = remoteHost(ops[0])
	}
	if host == "" || isLoopbackHost(host) {
		return
	}
	w.cloneInto(cs.cwd, ops, hostSeverity(cs, host))
}

// cloneInto records the clone of ops[0] into ops[1], or into the
// directory named after the repository: a directory the clone makes.
func (w *walk) cloneInto(dir string, ops []string, sev Severity) {
	into := ""
	if len(ops) > 1 {
		into = ops[1]
	} else {
		into = strings.TrimSuffix(strings.TrimRight(ops[0], "/"), ".git")
		into = into[strings.LastIndexAny(into, "/:")+1:]
	}
	if k := fileKey(dir, into); k != "" && !w.inspect {
		w.cloned(k, sev, nil)
	}
}

// gh records gh repo clone as a clone, and the file or directory that gh
// release download is told to write as a download.
func (w *walk) gh(cs *catState, v *view) {
	opts, ops := scanArgs(v.args, optSpec{short: "RpODAu", long: set("--repo", "--pattern", "--output", "--dir", "--archive", "--upstream-remote-name")})
	switch {
	case len(ops) > 2 && ops[0] == "repo" && ops[1] == "clone":
		w.cloneInto(cs.cwd, ops[2:min(len(ops), 4)], Low)
	case len(ops) > 1 && ops[0] == "release" && ops[1] == "download":
		for _, o := range opts {
			switch o.name {
			case "-O", "--output":
				w.download(cs.cwd, o.val, High, false)
			case "-D", "--dir":
				w.downloadDir(cs.cwd, o.val, High, nil)
			}
		}
	}
}

// archiveSuffixes are cut from an archive's name to guess the directory
// it unpacks into.
var archiveSuffixes = []string{".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".tgz", ".tbz2", ".txz", ".tar", ".zip"}

// extract records what unpacking a downloaded archive gives as a
// downloaded directory: the directory named with -C or -d when it was
// made for that, see downloadDir, or the one named as the archive is. A
// command that only lists or tests the archive unpacks nothing.
func (w *walk) extract(cs *catState, v *view) {
	if w.session() == nil {
		return
	}
	archive, into := "", ""
	if v.base == "unzip" {
		opts, ops := scanArgs(v.args, optSpec{short: "dxP"})
		if hasOpt(opts, "-l", "-t", "-p", "-c", "-v", "-z", "-Z") {
			return
		}
		if len(ops) > 0 {
			archive = ops[0]
		}
		for _, o := range opts {
			if o.name == "-d" && o.hasVal {
				into = o.val
			}
		}
	} else {
		mode, refs := tarRead(v.args)
		if mode != 'x' {
			return
		}
		for _, ref := range refs {
			switch {
			case ref.role&roleRead != 0 && archive == "":
				archive = ref.path
			case ref.role&roleWrite != 0:
				into = ref.path
			}
		}
	}
	from := w.lookup(fileKey(cs.cwd, archive))
	if from == nil || !from.downloaded || from.dir {
		return
	}
	if into != "" {
		w.downloadDir(cs.cwd, into, from.dlSev, from.seqs)
		return
	}
	// Without a directory named the archive is unpacked where the command
	// runs, and its own top directory is taken to be named as the archive
	// is, as it mostly is.
	w.downloadDir(cs.cwd, ".", from.dlSev, from.seqs)
	for _, suf := range archiveSuffixes {
		if stem, ok := strings.CutSuffix(archive, suf); ok {
			if k := fileKey(cs.cwd, stem); k != "" && !w.inspect && !systemPrefixes[k] {
				w.filled(k, from.dlSev, from.seqs)
			}
			return
		}
	}
}
