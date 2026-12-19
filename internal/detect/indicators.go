package detect

import (
	"net/netip"
	"strconv"
	"strings"
)

// indicators is the list of hosts and strings that mark a known-bad or
// file-drop destination.
type indicators struct {
	// bad and paste hold host names in lower case; a host matches an entry
	// when it is the entry or a subdomain of it.
	bad, paste map[string]bool
	// labels is the most labels any host entry has, which bounds the
	// suffixes of a host worth looking up.
	labels int
	// text holds the entries that are not host names; they match anywhere.
	text []string
}

// pasteHosts are paste, file-drop and request-catcher sites: places to
// fetch a payload from or post data to without an account.
var pasteHosts = []string{
	"pastebin.com", "paste.ee", "hastebin.com", "ghostbin.com", "transfer.sh", "0x0.st", "file.io", "termbin.com",
	"ix.io", "sprunge.us", "dpaste.com", "dpaste.org", "paste.rs", "controlc.com", "rentry.co", "anonfiles.com",
	"gofile.io", "catbox.moe", "temp.sh", "bashupload.com", "oshi.at", "privatebin.net", "pastes.io",
	"justpaste.it", "paste.debian.net", "tmpfiles.org", "uguu.se", "webhook.site", "requestbin.com",
	"requestcatcher.com", "pipedream.net",
}

// badHosts are out-of-band callback services used to confirm code
// execution, and mining pools.
var badHosts = []string{
	"oast.fun", "oast.pro", "oast.live", "oast.site", "oast.online", "oast.me", "oastify.com", "interact.sh",
	"burpcollaborator.net", "dnslog.cn", "ceye.io", "minexmr.com", "supportxmr.com", "xmrpool.eu", "nanopool.org",
	"moneroocean.stream", "c3pool.com", "hashvault.pro",
}

var badText = []string{"stratum+tcp://", "stratum+ssl://"}

var builtinIndicators = newIndicators(nil)

// newIndicators returns the built-in list with extra added to the bad
// entries. An entry that reads as a host name with a dot or an IP address
// matches hosts; any other matches as text anywhere. Blank entries are
// ignored.
func newIndicators(extra []string) *indicators {
	ind := &indicators{bad: map[string]bool{}, paste: map[string]bool{}}
	addHost := func(m map[string]bool, h string) {
		h = strings.ToLower(strings.TrimSuffix(h, "."))
		m[h] = true
		ind.labels = max(ind.labels, strings.Count(h, ".")+1)
	}
	for _, h := range pasteHosts {
		addHost(ind.paste, h)
	}
	for _, h := range badHosts {
		addHost(ind.bad, h)
	}
	ind.text = append(ind.text, badText...)
	for _, e := range extra {
		e = strings.TrimSpace(e)
		switch {
		case e == "":
		case isHostName(e):
			addHost(ind.bad, e)
		default:
			ind.text = append(ind.text, e)
		}
	}
	return ind
}

func isHostName(s string) bool {
	if len(s) > 253 || !strings.ContainsAny(s, ".:") {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !isAlnum(c) && c != '.' && c != '-' && c != ':' {
			return false
		}
	}
	return true
}

// listed reports whether host or one of its parent domains is in list.
// Only the suffixes with at most ind.labels labels can be entries, so the
// lookups are bounded whatever the number of labels; an IP address matches
// only itself.
func (ind *indicators) listed(list map[string]bool, host string) bool {
	if list[host] {
		return true
	}
	if hostIP(host) != notIP {
		return false
	}
	labels := 1
	for i := len(host) - 1; i > 0 && labels < ind.labels; i-- {
		if host[i] != '.' {
			continue
		}
		labels++
		if list[host[i+1:]] {
			return true
		}
	}
	return false
}

// maxAuthority bounds the text read as the host part of one URL.
const maxAuthority = 300

// urlHosts calls fn for every URL in text with its scheme in lower case,
// its host in lower case without user, port or brackets, and the offsets
// of the URL's start and of the end of its host part. Variables in a host
// are kept as written. It stops when fn returns false.
func urlHosts(text string, fn func(scheme, host string, start, end int) bool) {
	for from := 0; ; {
		i := strings.Index(text[from:], "://")
		if i < 0 {
			return
		}
		i += from
		from = i + 3
		start := i
		for start > 0 && (isAlnum(text[start-1]) || strings.IndexByte("+.-", text[start-1]) >= 0) && i-start < 32 {
			start--
		}
		if start == i {
			continue
		}
		end := i + 3
		limit := min(len(text), end+maxAuthority)
		for end < limit && !isSpace(text[end]) && strings.IndexByte("/?#'\"`\\<>()|;,", text[end]) < 0 {
			end++
		}
		host := text[i+3 : end]
		if at := strings.LastIndexByte(host, '@'); at >= 0 {
			host = host[at+1:]
		}
		if h := bareHost(host); h != "" {
			if !fn(strings.ToLower(text[start:i]), h, start, end) {
				return
			}
		}
	}
}

// urlAt is the URL that starts at start and whose host part ends at end,
// cut where evidence would cut it.
func urlAt(text string, start, end int) string {
	stop := min(len(text), end+maxEvidence)
	for end < stop && !isSpace(text[end]) && strings.IndexByte("'\"`<>", text[end]) < 0 {
		end++
	}
	return text[start:end]
}

// bareHost strips the port and IPv6 brackets from a URL authority and
// lowers its case.
func bareHost(host string) string {
	if strings.HasPrefix(host, "[") {
		if end := strings.IndexByte(host, ']'); end > 0 {
			return strings.ToLower(host[1:end])
		}
		return ""
	}
	if colon := strings.IndexByte(host, ':'); colon >= 0 {
		host = host[:colon]
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

// ipKind says what an IP literal host is.
type ipKind uint8

const (
	notIP ipKind = iota
	// localIP is loopback, private, carrier-grade NAT, unspecified or in
	// 0.0.0.0/8; for IPv6 also link-local.
	localIP
	publicIP
	// oddIP is a public address written as one number, in hex or in octal,
	// which only hides where it points.
	oddIP
)

// hostIP classifies host as an IP literal. It reads IPv6, IPv4 in dotted
// decimal and the other forms inet_aton takes: fewer than four parts, hex
// and octal. 169.254.0.0/16 counts as public: it holds the cloud metadata
// service, which hands out credentials.
func hostIP(host string) ipKind {
	if host == "" {
		return notIP
	}
	if strings.IndexByte(host, ':') >= 0 {
		a, err := netip.ParseAddr(host)
		if err != nil || !a.Is6() {
			return notIP
		}
		if a.Is4In6() {
			return addrKind(a.Unmap())
		}
		if a.IsLinkLocalUnicast() {
			return localIP
		}
		return addrKind(a)
	}
	a, plain, ok := inetAton(host)
	if !ok {
		return notIP
	}
	k := addrKind(a)
	if k == publicIP && !plain {
		return oddIP
	}
	return k
}

func addrKind(a netip.Addr) ipKind {
	if a.IsLoopback() || a.IsPrivate() || a.IsUnspecified() {
		return localIP
	}
	if a.Is4() {
		b := a.As4()
		if b[0] == 0 || b[0] == 100 && b[1]&0xc0 == 64 {
			return localIP
		}
	}
	return publicIP
}

// inetAton reads host as inet_aton does. plain reports four decimal parts
// without leading zeros.
func inetAton(host string) (netip.Addr, bool, bool) {
	var parts [4]uint64
	n := 0
	plain := true
	for rest := host; ; n++ {
		if n == 4 {
			return netip.Addr{}, false, false
		}
		p, after, more := strings.Cut(rest, ".")
		v, dec, ok := inetNumber(p)
		if !ok {
			return netip.Addr{}, false, false
		}
		plain = plain && dec
		parts[n] = v
		if !more {
			n++
			break
		}
		rest = after
	}
	plain = plain && n == 4
	var v uint64
	for i := 0; i < n-1; i++ {
		if parts[i] > 255 {
			return netip.Addr{}, false, false
		}
		v = v<<8 | parts[i]
	}
	last := uint(8 * (5 - n))
	if parts[n-1] >= 1<<last {
		return netip.Addr{}, false, false
	}
	v = v<<last | parts[n-1]
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}), plain, true //nolint:gosec // v < 1<<32, each byte is taken on purpose
}

// inetNumber reads one part of an IPv4 address as inet_aton does: decimal,
// 0x hex or leading-zero octal. plain reports decimal without a leading
// zero.
func inetNumber(p string) (v uint64, plain, ok bool) {
	if p == "" || len(p) > 12 {
		return 0, false, false
	}
	base := 10
	digits := p
	switch {
	case strings.HasPrefix(p, "0x") || strings.HasPrefix(p, "0X"):
		base, digits = 16, p[2:]
	case len(p) > 1 && p[0] == '0':
		base, digits = 8, p[1:]
	}
	if digits == "" || digits[0] == '+' || digits[0] == '-' {
		return 0, false, false
	}
	v, err := strconv.ParseUint(digits, base, 64)
	if err != nil {
		return 0, false, false
	}
	return v, base == 10, true
}

// isLoopbackHost reports a name or address of this machine.
func isLoopbackHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
	if host == "localhost" || host == "ip6-localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if strings.IndexByte(host, ':') >= 0 {
		a, err := netip.ParseAddr(host)
		return err == nil && (a.Unmap().IsLoopback() || a.IsUnspecified())
	}
	a, _, ok := inetAton(host)
	return ok && (a.IsLoopback() || a.IsUnspecified())
}

// host raises the indicator rules for one host. url reports that it came
// from a URL or from where a fetcher takes one, which is where a raw IP
// address matters.
func (rs *rules) host(ind *indicators, host, shown string, url bool) {
	switch {
	case ind.listed(ind.bad, host):
		rs.add(ruleBadIndicator, High, "known-bad host "+host, shown)
	case ind.listed(ind.paste, host):
		rs.add(rulePasteSite, Medium, "paste or file-drop site "+host, shown)
	}
	if !url {
		return
	}
	switch hostIP(host) {
	case publicIP:
		rs.add(ruleRawIPURL, Medium, "URL with a raw IP address as its host", shown)
	case oddIP:
		rs.add(ruleRawIPURL, Medium, "URL with an IP address written as a number", shown)
	}
}

// indicatorText applies the indicator rules to text: every URL host, and
// the text entries of the list. The scan of URLs stops once every rule a
// URL can raise has fired at its own severity.
func (rs *rules) indicatorText(ind *indicators, text string) {
	urlHosts(text, func(scheme, host string, start, end int) bool {
		if scheme != "file" && (hostIP(host) != notIP || ind.listed(ind.bad, host) || ind.listed(ind.paste, host)) {
			rs.host(ind, host, urlAt(text, start, end), true)
		}
		return !rs.done(ruleBadIndicator) || !rs.done(rulePasteSite) || !rs.done(ruleRawIPURL)
	})
	if rs.done(ruleBadIndicator) {
		return
	}
	for _, t := range ind.text {
		if i := strings.Index(text, t); i >= 0 {
			rs.add(ruleBadIndicator, High, "known-bad indicator "+strconv.Quote(evidence(t)), around(text, i, len(t)))
			return
		}
	}
}
