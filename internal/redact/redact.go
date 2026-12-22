// Package redact replaces the secrets it recognises in text and in JSON
// with a marker that names their kind. It knows the formats of common
// tokens and the places a password is usually written; a secret in another
// form stays.
package redact

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
)

// mark takes the place of a secret of kind.
func mark(kind string) string { return "[redacted:" + kind + "]" }

// rule finds secrets of one kind. A match begins at one of gates, which are
// lower case: the text is searched for those, and re, which is anchored, is
// tried only where one stands. A regular expression run over the whole of a
// large input would hold up the hook that waits for the entry.
type rule struct {
	kind  string
	gates []string
	// re has the secret as its first group, or as the whole match when it
	// has no group.
	re *regexp.Regexp
	// after, when set, is what the text before the gate must satisfy.
	after func(before string) bool
	// keep, when set, reports a match that is no secret; next is the text
	// after it.
	keep func(secret, next string) bool
}

// secretNames ends the name of a variable, a field or an option that holds
// a secret.
const secretNames = `(?:password|passwd|passphrase|[_-]pass|secret|token|api[_-]?key|access[_-]?key|secret[_-]?key|private[_-]?key|auth[_-]?key|credentials?)`

var (
	nameGates = []string{"passw", "passphrase", "_pass", "-pass", "secret", "token", "api", "access", "private", "auth", "credential"}
	// bare is a character an unquoted value may have.
	bare = "[^\\s\"'$<>;&|(){}\\[\\],=\\\\`]"
)

func at(re string) *regexp.Regexp { return regexp.MustCompile("^(?:" + re + ")") }

// The formats with a prefix of their own come first: their marker says
// more than that of an assignment. They match a token cut short too, as
// the evidence of a finding or the head of a long input can hold one.
var rules = []rule{
	{kind: "private-key", gates: []string{"-----begin "}, re: at(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|$)`)},
	{kind: "age-key", gates: []string{"age-secret-key-"}, re: at(`AGE-SECRET-KEY-1[0-9A-Z]{8,}`)},
	{kind: "aws-key", gates: []string{"akia", "asia"}, after: wordStart, re: at(`(?:AKIA|ASIA)[0-9A-Z]{12,}`)},
	{kind: "github-token", gates: []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"}, after: wordStart, re: at(`(?:gh[pousr]_|github_pat_)[0-9A-Za-z_]{8,}`)},
	{kind: "gitlab-token", gates: []string{"glpat-"}, after: wordStart, re: at(`glpat-[0-9A-Za-z_-]{8,}`)},
	{kind: "slack-token", gates: []string{"xox", "xapp-"}, after: wordStart, re: at(`(?:xox[abeprs]|xapp)-[0-9A-Za-z-]{8,}`)},
	{kind: "api-key", gates: []string{"sk-"}, after: wordStart, re: at(`sk-[0-9A-Za-z_-]{16,}`), keep: noDigit},
	{kind: "stripe-key", gates: []string{"sk_", "rk_", "whsec_"}, after: wordStart, re: at(`(?:[sr]k_(?:live|test)_|whsec_)[0-9A-Za-z]{8,}`)},
	{kind: "google-key", gates: []string{"aiza", "ya29."}, after: wordStart, re: at(`(?:AIza|ya29\.)[0-9A-Za-z_-]{16,}`)},
	{kind: "package-token", gates: []string{"npm_", "pypi-", "hf_"}, after: wordStart, re: at(`npm_[0-9A-Za-z]{20,}|pypi-[0-9A-Za-z_-]{20,}|hf_[0-9A-Za-z]{20,}`)},
	{kind: "jwt", gates: []string{"eyj"}, after: wordStart, re: at(`eyJ[0-9A-Za-z_-]{8,}\.[0-9A-Za-z_-]{8,}(?:\.[0-9A-Za-z_-]*)?`)},
	{kind: "url-password", gates: []string{"://"}, re: at(`://[^\s/:@"'\[]*:([^\s/@"'$<\[][^\s/@"']*)@`)},
	{kind: "authorization", gates: []string{"authorization"}, re: at(`(?i)authorization\\?["']?\s*[:=]\s*\\?["']?(?:(?:bearer|basic|token)\s+)?([^\s"'$\\<\[]{8,})`)},
	{kind: "authorization", gates: []string{"bearer"}, after: wordStart, re: at(`(?i)bearer\s+([0-9A-Za-z._~+/=-]{16,})`)},
	{kind: "password", gates: []string{"-u", "--user"}, after: optionStart, re: at(`(?:-u|--user)[\s=]\s*["']?[^\s:"']+:([^\s"'$\[][^\s"']*)`), keep: number},
	{kind: "password", gates: []string{"sshpass"}, after: wordStart, re: at(`sshpass\s+-p\s*["']?([^\s"'$\[][^\s"']*)`)},
	// name="value" and name: 'value', also with the quotes escaped, as in
	// JSON inside a string. In double quotes $NAME is a reference.
	named(`\\?["']?\s*[:=]\s*(?:"([^"$\[](?:[^"\\]|\\.)*)|\\"([^"$\[\\][^"\\]*)|'([^'\[][^']*))`, nil),
	// name=value, as in a shell, an environment file or a URL.
	named(`=(`+bare+`(?:`+bare+`|[$\[\]=]){3,})`, isCall),
	// name = value and name: value are also how programs are written, so
	// the value must look like no word.
	named(`\s*[:=]\s+(`+bare+`(?:`+bare+`|[$\[\]=]){7,})`, func(s, next string) bool { return isCall(s, next) || noDigit(s, next) }),
	{kind: "secret", gates: append([]string{"pass"}, nameGates...), after: inOption, re: at(`(?i)(?:pass|` + secretNames + `)\s+["']?([^\s"'$\[-][^\s"']{3,})`)},
}

func named(value string, keep func(secret, next string) bool) rule {
	return rule{kind: "secret", gates: nameGates, re: at(`(?i)` + secretNames + value), keep: keep}
}

var secretName = regexp.MustCompile(`(?i)` + secretNames + `$`)

func wordStart(before string) bool {
	return before == "" || !isWordByte(before[len(before)-1])
}

func isWordByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func optionStart(before string) bool {
	return before == "" || strings.IndexByte(" \t\r\n", before[len(before)-1]) >= 0
}

// maxOption bounds how far back the start of an option is looked for.
const maxOption = 40

// inOption reports a before that ends in the beginning of an option, such
// as --db-.
func inOption(before string) bool {
	from := len(before)
	for from > 0 && len(before)-from < maxOption && (before[from-1] == '-' || before[from-1] >= 'a' && before[from-1] <= 'z') {
		from--
	}
	return from < len(before) && before[from] == '-' && optionStart(before[:from])
}

func isCall(_, next string) bool { return strings.HasPrefix(next, "(") }

func noDigit(s, _ string) bool { return !strings.ContainsAny(s, "0123456789") }

func number(s, _ string) bool { return strings.Trim(s, "0123456789") == "" }

// Text returns s with the secrets in it replaced, and how many there were.
func Text(s string) (string, int) { return replaceAll(s, nil) }

// replaceAll is Text, and hands each secret to found when that is set.
func replaceAll(s string, found func(string)) (string, int) {
	lower, n := asciiLower(s), 0
	for i := range rules {
		if to, k := rules[i].replace(s, lower, found); k > 0 {
			s, lower = to, asciiLower(to)
			n += k
		}
	}
	return s, n
}

// replace is Text for one rule. lower is s in lower case, byte for byte.
func (r *rule) replace(s, lower string, found func(string)) (string, int) {
	next := make([]int, len(r.gates))
	for i, g := range r.gates {
		next[i] = indexFrom(lower, g, 0)
	}
	var out strings.Builder
	done, n, pos := 0, 0, 0
	for {
		hit := len(s)
		for i, g := range r.gates {
			if next[i] < pos {
				next[i] = indexFrom(lower, g, pos)
			}
			hit = min(hit, next[i])
		}
		if hit == len(s) {
			break
		}
		pos = hit + 1
		if r.after != nil && !r.after(s[:hit]) {
			continue
		}
		m := r.re.FindStringSubmatchIndex(s[hit:])
		if m == nil {
			continue
		}
		from, to := m[0], m[1]
		for g := 2; g < len(m); g += 2 {
			if m[g] >= 0 {
				from, to = m[g], m[g+1]
			}
		}
		from, to = hit+from, hit+to
		pos = to
		if r.keep != nil && r.keep(s[from:to], s[to:]) {
			continue
		}
		if found != nil {
			found(s[from:to])
		}
		out.WriteString(s[done:from])
		out.WriteString(mark(r.kind))
		done = to
		n++
	}
	if n == 0 {
		return s, 0
	}
	out.WriteString(s[done:])
	return out.String(), n
}

// indexFrom is the index of sub in s from the index from on, or len(s).
func indexFrom(s, sub string, from int) int {
	if i := strings.Index(s[from:], sub); i >= 0 {
		return from + i
	}
	return len(s)
}

// asciiLower keeps the length of s, which strings.ToLower does not for
// every character.
func asciiLower(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			b := []byte(s)
			for ; i < len(b); i++ {
				if b[i] >= 'A' && b[i] <= 'Z' {
					b[i] += 'a' - 'A'
				}
			}
			return string(b)
		}
	}
	return s
}

const (
	// minKnown is the shortest secret a Known looks for: a shorter one is
	// found in words that have nothing to do with it.
	minKnown = 4
	maxKnown = 256
	// knownHead is how much of a secret must stand in a text for the text
	// to hold the secret cut short.
	knownHead = 12
)

// Known is the secrets of one event. What is said about the event may
// quote one without the words that tell it is a secret, or only its head.
type Known struct{ secrets []string }

func (k *Known) add(s string) {
	if len(s) >= minKnown && len(k.secrets) < maxKnown && !slices.Contains(k.secrets, s) {
		k.secrets = append(k.secrets, s)
	}
}

// KnownInJSON is the secrets JSON would replace in raw.
func KnownInJSON(raw json.RawMessage) *Known {
	k := &Known{}
	walk(raw, k.add)
	k.sort()
	return k
}

// KnownInText is the secrets Text would replace in s.
func KnownInText(s string) *Known {
	k := &Known{}
	replaceAll(s, k.add)
	k.sort()
	return k
}

// sort puts the longest first: a secret can hold another.
func (k *Known) sort() {
	slices.SortStableFunc(k.secrets, func(a, b string) int { return len(b) - len(a) })
}

// Text is the package's Text, and replaces the known secrets as well.
func (k *Known) Text(s string) string {
	s, _ = Text(s)
	for _, secret := range k.secrets {
		head := secret[:min(len(secret), knownHead)]
		for pos := 0; ; {
			i := strings.Index(s[pos:], head)
			if i < 0 {
				break
			}
			from := pos + i
			to := from + len(head)
			for to < len(s) && to-from < len(secret) && s[to] == secret[to-from] {
				to++
			}
			s = s[:from] + mark("secret") + s[to:]
			pos = from + len(mark("secret"))
		}
	}
	return s
}

// JSON returns the JSON text raw with the secrets in its strings replaced,
// and how many there were. A string under a key that names a secret is one
// as a whole. What is not replaced keeps its bytes, and raw itself is
// returned when nothing is. raw must be valid JSON.
func JSON(raw json.RawMessage) (json.RawMessage, int) { return walk(raw, nil) }

func walk(raw json.RawMessage, found func(string)) (json.RawMessage, int) {
	var out []byte
	done, n := 0, 0
	secret := false
	for i := 0; i < len(raw); i++ {
		switch raw[i] {
		case '{', '}', ']':
			secret = false
		case '"':
			end := stringEnd(raw, i)
			text := unquote(raw[i:end])
			key := isKey(raw[end:])
			var (
				to string
				k  int
			)
			if secret && !key && text != "" {
				to, k = mark("secret"), 1
				if found != nil {
					found(text)
				}
			} else {
				to, k = replaceAll(text, found)
			}
			if key {
				secret = secretName.MatchString(text)
			}
			if k > 0 {
				out = append(append(out, raw[done:i]...), quote(to)...)
				done = end
				n += k
			}
			i = end - 1
		}
	}
	if n == 0 {
		return raw, 0
	}
	return append(out, raw[done:]...), n
}

// stringEnd is the index after the string that starts at i.
func stringEnd(raw []byte, i int) int {
	for i++; i < len(raw); i++ {
		switch raw[i] {
		case '\\':
			i++
		case '"':
			return i + 1
		}
	}
	return len(raw)
}

func isKey(rest []byte) bool {
	rest = bytes.TrimLeft(rest, " \t\r\n")
	return len(rest) > 0 && rest[0] == ':'
}

func unquote(lit []byte) string {
	if len(lit) >= 2 && bytes.IndexByte(lit, '\\') < 0 {
		return string(lit[1 : len(lit)-1])
	}
	var s string
	_ = json.Unmarshal(lit, &s) // raw is valid JSON
	return s
}

func quote(s string) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s) // a string always encodes
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}
