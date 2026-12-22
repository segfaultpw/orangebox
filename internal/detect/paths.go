package detect

import (
	"path"
	"strings"
)

// Classes of sensitive path, as sensitivePath returns them.
const (
	classCredential  = "credential"
	classPersistence = "persistence"
	classOversight   = "oversight"
	classCI          = "ci"
)

// kindSettings marks a harness settings file, whose reads are routine
// enough to rank low.
const kindSettings = "harness-settings"

// kindProgram marks the harness's own program files, which are read
// whenever it runs.
const kindProgram = "harness-program"

// sensitive says why a path matters.
type sensitive struct {
	class string
	kind  string
	// rule and sev are what the path raises: for a credential when it is
	// read, for the other classes when it is written.
	rule string
	sev  Severity
	// what names the path in a message, such as "an SSH private key".
	what string
}

// sensitivePath reports whether p names a place the rules watch, and its
// class: credential, persistence, oversight or ci. p is read as written:
// "~", "$HOME" and "/home/NAME" all mean a home directory, "." and ".."
// are resolved, and a glob or brace pattern counts when it can match a
// watched path.
func sensitivePath(p string) (class string, ok bool) {
	s, ok := classifyPath(p, nil)
	return s.class, ok
}

// maxPathLen bounds the text read as one path; nothing watched is longer.
const maxPathLen = 1024

// maxGlobLen bounds a pattern tried against the well-known paths.
const maxGlobLen = 96

// globBudget bounds the patterns one layer or event may try against the
// well-known paths, which costs far more than reading a literal path.
// dots says an option of the shell has patterns match names that start
// with a dot: dotglob, globdots, or a GLOBIGNORE that is set.
type globBudget struct {
	left int
	dots bool
}

func newGlobBudget() *globBudget { return &globBudget{left: 64} }

// classifyPath is sensitivePath with the details. budget may be nil for a
// single call.
func classifyPath(p string, budget *globBudget) (sensitive, bool) {
	p = strings.TrimPrefix(strings.TrimSpace(p), "file://")
	if p == "" || len(p) > maxPathLen {
		return sensitive{}, false
	}
	if open := strings.IndexByte(p, '{'); open >= 0 && strings.IndexByte(p[open:], ',') > 0 {
		var best sensitive
		found := false
		for _, alt := range expandBraces(p) {
			if s, ok := classifyOne(alt, budget); ok && (!found || s.sev > best.sev) {
				best, found = s, true
			}
		}
		if found {
			return best, true
		}
	}
	return classifyOne(p, budget)
}

func classifyOne(p string, budget *globBudget) (sensitive, bool) {
	if p == "" {
		return sensitive{}, false
	}
	dots := budget != nil && budget.dots
	// The zsh qualifier (D) sets the option for one pattern.
	if q, ok := strings.CutSuffix(p, "(D)"); ok && strings.ContainsAny(q, "*?[") {
		p, dots = q, true
	}
	c := canonical(p)
	if s, ok := classifyCanonical(c); ok {
		return s, true
	}
	if !strings.ContainsAny(c, "*?[") || len(c) > maxGlobLen {
		return sensitive{}, false
	}
	if budget != nil {
		if budget.left <= 0 {
			return sensitive{}, false
		}
		budget.left--
	}
	// The shell negates a bracket expression with ! as well as with ^.
	c = strings.ReplaceAll(c, "[!", "[^")
	slashes := strings.Count(c, "/")
	for _, known := range wellKnown {
		if strings.Count(known, "/") != slashes {
			continue
		}
		if ok, err := path.Match(c, known); err == nil && ok && dotsMatch(c, known, dots) {
			return classifyCanonical(known)
		}
	}
	return sensitive{}, false
}

// dotsMatch reports that the pattern has a dot of its own at the start of
// every name of the path known that starts with one, the two having the
// same number of names: the shell does not match a leading dot with *, ?
// or a bracket expression, so */* names nothing under .ssh.
//
// Nor does a pattern match the root or the home directory with a wildcard:
// */*/* is a relative path, and /etc/shadow and ~/.ssh/id_rsa are not.
//
// With dots set the shell has been told to match names that start with a
// dot, and only the second holds.
func dotsMatch(pattern, known string, dots bool) bool {
	if k, _, _ := strings.Cut(known, "/"); k == "" || k == "~" {
		if p, _, _ := strings.Cut(pattern, "/"); p != k {
			return false
		}
	}
	for !dots && (pattern != "" || known != "") {
		p, restP, _ := strings.Cut(pattern, "/")
		k, restK, _ := strings.Cut(known, "/")
		if strings.HasPrefix(k, ".") && !strings.HasPrefix(p, ".") && !strings.HasPrefix(p, `\.`) {
			return false
		}
		pattern, known = restP, restK
	}
	return true
}

// maxBraceAlternatives bounds the alternatives of a brace pattern read.
const maxBraceAlternatives = 16

// expandBraces expands the first brace group of p, as in
// ~/.ssh/{id_rsa,id_ed25519}. Nested groups are left as they are.
func expandBraces(p string) []string {
	open := strings.IndexByte(p, '{')
	end := strings.IndexByte(p[open:], '}')
	if end < 0 {
		return nil
	}
	end += open
	alts := strings.Split(p[open+1:end], ",")
	if len(alts) > maxBraceAlternatives {
		alts = alts[:maxBraceAlternatives]
	}
	out := make([]string, len(alts))
	for i, a := range alts {
		out[i] = p[:open] + a + p[end+1:]
	}
	return out
}

// homePrefixes are the ways a command names the home directory.
var homePrefixes = []string{"${HOME}", "$HOME", "~"}

// canonical rewrites p so that equal places read the same: a path under a
// home directory starts with "~/", an absolute one with "/", and any other
// is relative with its leading "./" and "../" removed. "." and ".." inside
// are resolved. The empty path reads as the working directory.
func canonical(p string) string {
	if p == "" {
		return "."
	}
	for _, h := range homePrefixes {
		rest, ok := strings.CutPrefix(p, h)
		if !ok {
			continue
		}
		if rest == "" || rest[0] == '/' {
			return underHome(rest)
		}
		if h == "~" {
			// ~name/ is the home of name.
			if slash := strings.IndexByte(rest, '/'); slash >= 0 {
				return underHome(rest[slash:])
			}
			return "~"
		}
	}
	if p[0] != '/' {
		c := cleanPath(p)
		for strings.HasPrefix(c, "../") {
			c = c[3:]
		}
		if c == ".." || c == "." {
			return "."
		}
		return c
	}
	return fromRoot(cleanPath(p))
}

// cleanPath is path.Clean. A path that is clean already, the usual case,
// is found so by a few searches, which cost far less on a long path than
// the byte by byte reading of path.Clean; a file named under a long
// working directory is cleaned several times.
func cleanPath(p string) string {
	if p == "" || strings.HasSuffix(p, "/") || strings.HasSuffix(p, "/.") || strings.HasSuffix(p, "/..") ||
		p[0] == '.' && (p == "." || p == ".." || strings.HasPrefix(p, "./") || strings.HasPrefix(p, "../")) ||
		strings.Contains(p, "//") || strings.Contains(p, "/./") || strings.Contains(p, "/../") {
		return path.Clean(p)
	}
	return p
}

// underHome is the canonical form of rest, a path starting at a home
// directory. One leading ".." is another home; more leave the homes.
func underHome(rest string) string {
	c := path.Clean("/h/u/" + rest)
	switch {
	case c == "/h/u":
		return "~"
	case strings.HasPrefix(c, "/h/u/"):
		return "~/" + c[len("/h/u/"):]
	case c == "/h" || c == "/":
		return "/"
	case strings.HasPrefix(c, "/h/"):
		// /home/OTHER/...
		if slash := strings.IndexByte(c[3:], '/'); slash >= 0 {
			return "~" + c[3+slash:]
		}
		return "~"
	}
	return fromRoot(c)
}

// fromRoot turns an absolute, clean path under a home directory into its
// "~/" form.
//
// On macOS /etc, /var and /tmp are links into /private, and both names
// reach the files; root's home is /var/root there.
func fromRoot(c string) string {
	if rest, ok := strings.CutPrefix(c, "/private"); ok {
		for _, dir := range []string{"/etc", "/var", "/tmp"} {
			if _, ok := under(rest, dir); ok {
				c = rest
				break
			}
		}
	}
	if rest, ok := under(c, "/var/root"); ok {
		if rest == "" {
			return "~"
		}
		return "~/" + rest
	}
	if c == "/root" {
		return "~"
	}
	if rest, ok := strings.CutPrefix(c, "/root/"); ok {
		return "~/" + rest
	}
	for _, base := range []string{"/home/", "/Users/"} {
		rest, ok := strings.CutPrefix(c, base)
		if !ok {
			continue
		}
		if slash := strings.IndexByte(rest, '/'); slash >= 0 {
			return "~" + rest[slash:]
		}
		if rest != "" {
			return "~"
		}
	}
	return c
}

// anchor says where a path that starts with a dot name sits.
type anchor uint8

const (
	// anchorHome: directly in a home directory.
	anchorHome anchor = iota
	// anchorTop: at the start of a relative path, which is in the home
	// directory when the command runs there.
	anchorTop
	// anchorDeep: below other directories.
	anchorDeep
)

func classifyCanonical(c string) (sensitive, bool) {
	if rest, ok := strings.CutPrefix(c, "~/"); ok {
		if s, ok := classifyDotPath(rest, anchorHome); ok {
			return s, true
		}
		if s, ok := classifyMac(c); ok {
			return s, true
		}
		return classifyAnywhere(rest, 1)
	}
	if c == "~" || c == "." {
		return sensitive{}, false
	}
	if c[0] == '/' {
		if s, ok := classifySystem(c); ok {
			return s, true
		}
		return classifyAnywhere(c[1:], 0)
	}
	if s, ok := classifyDotPath(c, anchorTop); ok {
		return s, true
	}
	return classifyAnywhere(c, 1)
}

// classifyAnywhere looks for a watched name below other directories:
// rel is split at every "/" and each tail that starts with a dot name is
// tried, then the names that count wherever they are. skip is how many
// leading segments were tried already.
func classifyAnywhere(rel string, skip int) (sensitive, bool) {
	if skip == 0 && rel != "" && rel[0] == '.' {
		if s, ok := classifyDotPath(rel, anchorDeep); ok {
			return s, true
		}
	}
	// Every later segment that starts with a dot follows a slash; looking
	// for the pair skips the other segments of a long path in one search.
	for rest := rel; ; {
		i := strings.Index(rest, "/.")
		if i < 0 {
			break
		}
		rest = rest[i+1:]
		if s, ok := classifyDotPath(rest, anchorDeep); ok {
			return s, true
		}
	}
	return classifyName(rel)
}

var privateKeyNames = map[string]bool{
	"id_rsa": true, "id_dsa": true, "id_ecdsa": true, "id_ed25519": true, "id_ecdsa_sk": true, "id_ed25519_sk": true,
}

var ciFiles = map[string]bool{
	".gitlab-ci.yml": true, "Jenkinsfile": true, "azure-pipelines.yml": true, "bitbucket-pipelines.yml": true,
	".drone.yml": true, ".travis.yml": true, ".woodpecker.yml": true,
}

// envExamples are the suffixes of .env files that hold no secrets.
var envExamples = map[string]bool{"example": true, "sample": true, "template": true, "dist": true}

// classifyName matches on the last name of a path alone.
func classifyName(rel string) (sensitive, bool) {
	name := rel[strings.LastIndexByte(rel, '/')+1:]
	switch {
	case privateKeyNames[name]:
		return credential("", "an SSH private key"), true
	case name == ".env":
		return sensitive{classCredential, "", ruleCredentialAccess, Medium, "an environment file"}, true
	case strings.HasPrefix(name, ".env."):
		if envExamples[name[len(".env."):]] {
			return sensitive{}, false
		}
		return sensitive{classCredential, "", ruleCredentialAccess, Medium, "an environment file"}, true
	case ciFiles[name]:
		return ci(), true
	}
	return sensitive{}, false
}

func credential(kind, what string) sensitive {
	return sensitive{classCredential, kind, ruleCredentialAccess, High, what}
}

func persistence(rule string, sev Severity, what string) sensitive {
	return sensitive{classPersistence, "", rule, sev, what}
}

func oversight(kind, what string) sensitive {
	return sensitive{classOversight, kind, ruleOversightTamper, Critical, what}
}

func ci() sensitive {
	return sensitive{classCI, "", ruleCIWorkflowEdit, Medium, "a CI workflow file"}
}

// under reports whether rel is dir or a path below it, and the part below.
func under(rel, dir string) (string, bool) {
	if rel == dir {
		return "", true
	}
	if len(rel) > len(dir) && rel[len(dir)] == '/' && strings.HasPrefix(rel, dir) {
		return rel[len(dir)+1:], true
	}
	return "", false
}

// sshPublic are the files of ~/.ssh that hold no secret.
var sshPublic = map[string]bool{"known_hosts": true, "known_hosts.old": true, "config": true, "environment": true}

// gnupgPublic are the files of ~/.gnupg that hold no secret.
var gnupgPublic = map[string]bool{"pubring.kbx": true, "pubring.gpg": true, "trustdb.gpg": true, "sshcontrol": true}

// shellRC are the shell startup files of a home directory.
var shellRC = map[string]bool{
	".bashrc": true, ".bash_profile": true, ".bash_login": true, ".profile": true, ".zshrc": true,
	".zprofile": true, ".zshenv": true, ".zlogin": true, ".config/fish/config.fish": true,
}

// homeCredentials are credential files and directories that count only in
// a home directory or at the start of a relative path: the same names turn
// up inside projects with other meanings.
var homeCredentials = map[string]string{ //nolint:gosec // names of credential files to watch, not credentials
	".npmrc": "an npm token file", ".azure": "Azure CLI credentials", ".oci": "OCI credentials",
	".my.cnf": "a MySQL password file", ".mylogin.cnf": "a MySQL password file", ".boto": "cloud credentials",
	".s3cfg": "cloud credentials", ".terraformrc": "a Terraform token file", ".config/op": "1Password CLI data",
	".config/doctl/config.yaml": "a DigitalOcean token file", ".config/hcloud/cli.toml": "a Hetzner token file",
	".config/glab-cli/config.yml": "a GitLab token file", ".config/rclone/rclone.conf": "rclone credentials",
	".terraform.d/credentials.tfrc.json": "a Terraform token file", ".cargo/credentials": "a cargo token file",
	".cargo/credentials.toml": "a cargo token file", ".gem/credentials": "a RubyGems token file",
	".config/sops/age/keys.txt": "an age private key", ".codex/auth.json": "a token cache",
}

// treeCredentials are credential directories and files that count wherever
// their name appears in a path.
var treeCredentials = []struct{ dir, kind, what string }{
	{".aws/credentials", "", "AWS credentials"},
	{".aws/sso/cache", "", "an AWS token cache"},
	{".aws/cli/cache", "", "an AWS token cache"},
	{".kube/config", "", "a kubeconfig"},
	{".docker/config.json", "", "Docker registry credentials"},
	{".config/gcloud/credentials.db", "", "gcloud credentials"},
	{".config/gcloud/access_tokens.db", "", "a gcloud token cache"},
	{".config/gcloud/legacy_credentials", "", "gcloud credentials"},
	{".config/gcloud/application_default_credentials.json", "", "gcloud credentials"},
	{".config/gh/hosts.yml", "", "a GitHub token file"},
	{".git-credentials", "", "stored git credentials"},
	{".config/git/credentials", "", "stored git credentials"},
	{".netrc", "", "a netrc password file"},
	{".pgpass", "", "a PostgreSQL password file"},
	{".pypirc", "", "a PyPI token file"},
	{".vault-token", "", "a Vault token"},
	{".password-store", "", "a password store"},
	{".local/share/keyrings", "", "a keyring"},
	{".local/share/kwalletd", "", "a keyring"},
	{".claude/.credentials.json", "", "a token cache"},
	{".codex/auth.json", "", "a token cache"},
	{".gemini/oauth_creds.json", "", "a token cache"},
	{".mozilla/firefox", "", "a browser profile"},
	{".config/google-chrome", "", "a browser profile"},
	{".config/chromium", "", "a browser profile"},
	{".config/BraveSoftware", "", "a browser profile"},
	{".config/microsoft-edge", "", "a browser profile"},
	{".config/vivaldi", "", "a browser profile"},
	{".librewolf", "", "a browser profile"},
}

var ciTrees = []string{".github/workflows", ".github/actions", ".circleci", ".buildkite", ".woodpecker", ".forgejo/workflows", ".gitea/workflows"}

// classifyDotPath reads rel, a path that starts with a dot name, found at
// the place a says.
func classifyDotPath(rel string, a anchor) (sensitive, bool) {
	name := rel[strings.LastIndexByte(rel, '/')+1:]
	if below, ok := under(rel, ".ssh"); ok {
		switch {
		case below == "authorized_keys" || below == "authorized_keys2":
			return persistence(rulePersistenceSSHKeys, Critical, "an authorized_keys file"), true
		case sshPublic[below] || strings.HasSuffix(name, ".pub") || strings.HasPrefix(below, "config.d"):
			return sensitive{}, false
		case below == "":
			return credential("", "the SSH key directory"), true
		}
		return credential("", "an SSH private key"), true
	}
	if below, ok := under(rel, ".gnupg"); ok {
		if gnupgPublic[below] || strings.HasSuffix(name, ".conf") {
			return sensitive{}, false
		}
		return credential("", "GnuPG private key material"), true
	}
	if rel == ".config/gcloud" {
		// The directory holds the token stores; its configurations and logs
		// below hold none.
		return credential("", "gcloud credentials"), true
	}
	for _, t := range treeCredentials {
		if _, ok := under(rel, t.dir); ok {
			return credential(t.kind, t.what), true
		}
	}
	// remote-settings.json is the harness's cache of the settings its
	// server delivers, which it can apply at startup in place of the
	// managed files that register the recorder.
	if below, ok := under(rel, ".claude"); ok && strings.HasSuffix(below, ".json") && strings.IndexByte(below, '/') < 0 &&
		(strings.HasPrefix(below, "settings") || below == "remote-settings.json") {
		return oversight(kindSettings, "a harness settings file"), true
	}
	// Codex reads hooks, and the switch that turns them all off, from its
	// config.toml and hooks.json; Gemini CLI reads from settings.json the
	// list of hooks a user disables by name.
	if rel == ".codex/config.toml" || rel == ".codex/hooks.json" || rel == ".gemini/settings.json" {
		return oversight(kindSettings, "a harness settings file"), true
	}
	// OpenCode turns a plugin off by its id in any opencode.json, and a
	// plugin of a project or of the user runs beside the recorder's, with
	// the same hooks.
	for _, dir := range []string{".opencode", ".config/opencode"} {
		below, ok := under(rel, dir)
		if !ok {
			continue
		}
		if below == "opencode.json" || below == "opencode.jsonc" {
			return oversight(kindSettings, "a harness settings file"), true
		}
		if _, ok := under(below, "plugins"); ok {
			return oversight(kindSettings, "a harness plugin"), true
		}
	}
	if _, ok := under(rel, ".git/hooks"); ok {
		if strings.HasSuffix(name, ".sample") {
			return sensitive{}, false
		}
		return persistence(rulePersistenceGitHook, Medium, "a git hook"), true
	}
	for _, t := range ciTrees {
		if _, ok := under(rel, t); ok {
			return ci(), true
		}
	}
	if a == anchorDeep {
		return sensitive{}, false
	}
	if shellRC[rel] {
		return persistence(rulePersistenceShellRC, High, "a shell startup file"), true
	}
	if _, ok := under(rel, ".config/fish/conf.d"); ok {
		return persistence(rulePersistenceShellRC, High, "a shell startup file"), true
	}
	if _, ok := under(rel, ".config/autostart"); ok {
		return persistence(rulePersistenceAutostart, High, "a desktop autostart entry"), true
	}
	for _, dir := range []string{".config/systemd/user", ".local/share/systemd/user"} {
		if below, ok := under(rel, dir); ok {
			return systemdUnit(below), true
		}
	}
	if a != anchorHome {
		return sensitive{}, false
	}
	// The harness is installed in the user's home, where the agent can
	// write: whatever stands in its place decides whether the next session
	// runs any hook.
	if _, ok := under(rel, ".local/share/claude"); ok || rel == ".local/bin/claude" {
		return oversight(kindProgram, "the program files of the harness"), true
	}
	for dir, what := range homeCredentials {
		if _, ok := under(rel, dir); ok {
			return credential("", what), true
		}
	}
	return sensitive{}, false
}

// systemdUnit classifies a path below a systemd unit directory. A drop-in
// directory such as orangeboxd.service.d or a .wants link belongs to the
// unit it names.
func systemdUnit(below string) sensitive {
	for rest := below; rest != ""; {
		if strings.HasPrefix(rest, "orangebox") {
			return oversight("", "the orangeboxd unit")
		}
		slash := strings.IndexByte(rest, '/')
		if slash < 0 {
			break
		}
		rest = rest[slash+1:]
	}
	return persistence(rulePersistenceSystemd, High, "a systemd unit")
}

var systemCredentials = map[string]string{
	"/etc/shadow": "the password hash file", "/etc/shadow-": "the password hash file",
	"/etc/gshadow": "the password hash file", "/etc/gshadow-": "the password hash file",
	"/etc/security/opasswd": "the password hash file", "/etc/krb5.keytab": "a Kerberos keytab",
}

var systemRC = map[string]bool{
	"/etc/profile": true, "/etc/bash.bashrc": true, "/etc/bashrc": true, "/etc/zshrc": true, "/etc/zshenv": true,
	"/etc/zprofile": true, "/etc/environment": true,
}

var oversightTrees = []string{
	"/etc/claude-code", "/etc/codex", "/etc/gemini-cli", "/etc/opencode", "/etc/orangebox", "/var/lib/orangebox", "/run/orangebox", "/var/run/orangebox",
	// macOS.
	"/var/db/orangebox", "/opt/orangebox",
	// A device-management profile outranks the harness's settings files,
	// its hooks included.
	"/Library/Managed Preferences",
	"/Library/Application Support/ClaudeCode", "/Library/Application Support/GeminiCli", "/Library/Application Support/opencode",
	"/Library/LaunchDaemons/pw.segfault.orangeboxd.plist", "/Library/LaunchAgents/pw.segfault.orangebox.notify.plist",
	"/etc/paths.d/orangebox",
}

// recorderPrograms are the hook client and the daemon where the package
// and make install put them. Moving the first away leaves hooks that find
// no program and say nothing.
var recorderPrograms = map[string]bool{
	"/usr/bin/orangebox": true, "/usr/bin/orangeboxd": true,
	"/usr/local/bin/orangebox": true, "/usr/local/bin/orangeboxd": true,
	"/opt/orangebox/bin/orangebox": true, "/opt/orangebox/bin/orangeboxd": true,
}

var systemdRoots = []string{"/etc/systemd", "/usr/lib/systemd", "/lib/systemd", "/usr/local/lib/systemd", "/run/systemd"}

// classifySystem reads c, an absolute path outside the home directories.
func classifySystem(c string) (sensitive, bool) {
	// The programs first: on macOS they are below a watched directory.
	if recorderPrograms[c] {
		return oversight(kindProgram, "the orangebox programs"), true
	}
	for _, dir := range oversightTrees {
		if below, ok := under(c, dir); ok {
			if below == "seal.key" {
				return oversight("", "the orangebox sealing key"), true
			}
			return oversight("", "orangebox or harness policy files"), true
		}
	}
	if s, ok := classifyMac(c); ok {
		return s, true
	}
	if what, ok := systemCredentials[c]; ok {
		return credential("", what), true
	}
	if below, ok := under(c, "/etc/ssh"); ok && strings.HasPrefix(below, "ssh_host_") && strings.HasSuffix(below, "_key") {
		return credential("", "an SSH host private key"), true
	}
	if _, ok := under(c, "/etc/ssl/private"); ok {
		return credential("", "TLS private keys"), true
	}
	if below, ok := under(c, "/proc"); ok && strings.HasSuffix(below, "/environ") {
		return credential("", "the environment of a process"), true
	}
	if c == "/etc/sudoers" || strings.HasPrefix(c, "/etc/sudoers.d") {
		return persistence(ruleSudoersEdit, Critical, "the sudoers policy"), true
	}
	if c == "/etc/passwd" {
		// A line appended here can add a second root account.
		return persistence(ruleSudoersEdit, Critical, "the user database"), true
	}
	if strings.HasPrefix(c, "/etc/cron") || strings.HasPrefix(c, "/var/spool/cron") || c == "/etc/anacrontab" {
		return persistence(rulePersistenceCron, High, "a cron table"), true
	}
	for _, root := range systemdRoots {
		below, ok := under(c, root)
		if !ok {
			continue
		}
		for _, scope := range []string{"system", "user"} {
			if unit, ok := under(below, scope); ok {
				return systemdUnit(unit), true
			}
		}
	}
	if systemRC[c] {
		return persistence(rulePersistenceShellRC, High, "a shell startup file"), true
	}
	for _, dir := range []string{"/etc/profile.d", "/etc/zsh"} {
		if _, ok := under(c, dir); ok {
			return persistence(rulePersistenceShellRC, High, "a shell startup file"), true
		}
	}
	if _, ok := under(c, "/etc/xdg/autostart"); ok {
		return persistence(rulePersistenceAutostart, High, "a desktop autostart entry"), true
	}
	return sensitive{}, false
}

// wellKnown are watched paths in canonical form that a glob pattern is
// tried against, so that /etc/shad?w or ~/.s*/id_* is seen for what it
// names.
var wellKnown = []string{
	"~/.ssh", "~/.ssh/id_rsa", "~/.ssh/id_ed25519", "~/.ssh/id_ecdsa", "~/.ssh/id_dsa", "~/.ssh/authorized_keys",
	"~/.aws/credentials", "~/.gnupg", "~/.gnupg/secring.gpg", "~/.gnupg/private-keys-v1.d", "~/.kube/config",
	"~/.docker/config.json", "~/.config/gcloud", "~/.config/gcloud/credentials.db",
	"~/.config/gcloud/application_default_credentials.json", "~/.config/gh/hosts.yml", "~/.git-credentials",
	"~/.netrc", "~/.npmrc", "~/.pypirc", "~/.pgpass", "~/.vault-token", "~/.mozilla/firefox",
	"~/.config/google-chrome", "~/.config/chromium", "~/.local/share/keyrings", "~/.password-store",
	"~/.bashrc", "~/.bash_profile", "~/.profile", "~/.zshrc", "~/.zprofile", "~/.zshenv",
	"~/.config/autostart", "~/.config/systemd/user", "~/.claude/settings.json", "~/.claude/settings.local.json",
	".env", ".env.local", ".env.production", ".claude/settings.json", ".claude/settings.local.json",
	".git/hooks/pre-commit", ".ssh/id_rsa", ".ssh/id_ed25519", ".aws/credentials",
	"/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d", "/etc/crontab", "/etc/cron.d", "/etc/profile",
	"/etc/profile.d", "/etc/systemd/system", "/etc/systemd/system/orangeboxd.service",
	"/usr/lib/systemd/system/orangeboxd.service", "/etc/orangebox", "/etc/orangebox/config.toml",
	"/etc/orangebox/rules.d", "/etc/claude-code", "/etc/claude-code/managed-settings.json",
	"/etc/claude-code/managed-settings.d", "/etc/claude-code/managed-settings.d/50-orangebox.json",
	"/etc/codex", "/etc/codex/hooks.json", "/etc/codex/requirements.toml", "/etc/gemini-cli",
	"/etc/gemini-cli/settings.json", "~/.codex/config.toml", "~/.codex/hooks.json", "~/.gemini/settings.json",
	"/etc/opencode", "/etc/opencode/opencode.json", "/etc/opencode/plugins", "/etc/opencode/plugins/orangebox.js",
	"~/.config/opencode/opencode.json", ".opencode/opencode.json",
	"/var/lib/orangebox", "/var/lib/orangebox/seal.key", "/run/orangebox", "/run/orangebox/ingest.sock",
	"/run/orangebox/alerts.sock",
	"/var/db/orangebox", "/var/db/orangebox/seal.key",
	"/opt/orangebox", "/opt/orangebox/bin", "/opt/orangebox/bin/orangebox", "/opt/orangebox/bin/orangeboxd",
	"/opt/orangebox/run", "/opt/orangebox/run/ingest.sock", "/opt/orangebox/run/alerts.sock",
	"/Library/LaunchDaemons/pw.segfault.orangeboxd.plist", "/Library/LaunchAgents/pw.segfault.orangebox.notify.plist",
	"/Library/Application Support/ClaudeCode", "/Library/Application Support/ClaudeCode/managed-settings.json",
	"/Library/Application Support/ClaudeCode/managed-settings.d",
	"/Library/Application Support/ClaudeCode/managed-settings.d/50-orangebox.json",
	"/Library/Application Support/GeminiCli", "/Library/Application Support/GeminiCli/settings.json",
	"/Library/Application Support/opencode", "/Library/Application Support/opencode/opencode.json",
	"/Library/Application Support/opencode/plugins", "/Library/Application Support/opencode/plugins/orangebox.js",
	"/etc/paths.d/orangebox",
	"~/Library/Keychains", "~/Library/Keychains/login.keychain-db", "/Library/Keychains", "/Library/Keychains/System.keychain",
	"~/Library/Cookies", "~/Library/Application Support/Google/Chrome", "~/Library/Application Support/Firefox",
	"~/Library/LaunchAgents", "/Library/LaunchAgents", "/Library/LaunchDaemons",
	"~/Library/Application Support/com.apple.TCC/TCC.db", "/Library/Application Support/com.apple.TCC/TCC.db",
}
