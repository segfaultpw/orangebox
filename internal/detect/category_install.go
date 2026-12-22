package detect

import "strings"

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
	case b == "brew":
		_, ops := scanArgs(args, optSpec{})
		switch {
		case len(ops) > 1 && (ops[0] == "install" || ops[0] == "reinstall" || ops[0] == "upgrade"):
			pkgs = ops[1:]
		case len(ops) > 2 && ops[0] == "tap":
			pkgs = ops[2:]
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
