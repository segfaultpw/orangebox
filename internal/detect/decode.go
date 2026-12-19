package detect

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"unicode"
	"unicode/utf8"
)

// minBase64Run is the shortest run of base64 characters decoded on sight.
// Shorter runs are mostly ordinary words.
const minBase64Run = 16

// minURLEscapes is how many %XX escapes a token needs before it is decoded,
// so that an ordinary URL with one encoded space is left alone.
const minURLEscapes = 3

// printable reports whether s is valid UTF-8 and at least 90 percent of its
// characters are printable or ordinary whitespace.
func printable(s string, r *run) bool {
	if !utf8.ValidString(s) {
		return false
	}
	n, bad := 0, 0
	for _, c := range s {
		if r.tick() {
			return false
		}
		n++
		if !unicode.IsPrint(c) && c != '\n' && c != '\t' && c != '\r' {
			bad++
		}
	}
	return n > 0 && bad*10 <= n
}

// sanitize makes the output of an explicit decoder or wrapper safe to keep
// as a layer: invalid UTF-8 becomes U+FFFD and C0 controls other than tab
// and newline are dropped.
func sanitize(s string, r *run) string {
	var b strings.Builder
	b.Grow(len(s))
	changed, inBad := false, false
	for i := 0; i < len(s); {
		if r.tick() {
			break
		}
		c, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case c == utf8.RuneError && size == 1:
			// One replacement per run of invalid bytes, as strings.ToValidUTF8.
			if !inBad {
				b.WriteRune(utf8.RuneError)
			}
			changed, inBad = true, true
		case isDroppedControl(c):
			changed, inBad = true, false
		default:
			b.WriteString(s[i : i+size])
			inBad = false
		}
		i += size
	}
	if !changed {
		return s
	}
	return b.String()
}

func isDroppedControl(c rune) bool { return c < 0x20 && c != '\t' && c != '\n' }

// visible reports whether s has a printable character other than space or
// U+FFFD.
func visible(s string, r *run) bool {
	for _, c := range s {
		if r.tick() {
			return false
		}
		if unicode.IsPrint(c) && !unicode.IsSpace(c) && c != utf8.RuneError {
			return true
		}
	}
	return false
}

// base64Value returns the value of a base64 digit in the standard or the
// URL-safe alphabet, or -1.
func base64Value(c byte) int {
	switch {
	case 'A' <= c && c <= 'Z':
		return int(c - 'A')
	case 'a' <= c && c <= 'z':
		return int(c-'a') + 26
	case '0' <= c && c <= '9':
		return int(c-'0') + 52
	case c == '+' || c == '-':
		return 62
	case c == '/' || c == '_':
		return 63
	}
	return -1
}

// decodeBase64Tool decodes as GNU base64 -d does: it writes what it decoded
// before the first invalid byte, decodes a final partial group, and starts
// a new group after padding; with ignoreGarbage (-i) it skips invalid bytes
// instead. It also skips whitespace and accepts the URL-safe alphabet,
// where base64 -d would stop: that only adds text after what the tool
// prints, never changes it.
func decodeBase64Tool(s string, ignoreGarbage bool, r *run) (string, bool) {
	out := make([]byte, 0, len(s)/4*3+3)
	var q [4]byte
	n := 0
	flush := func() {
		switch n {
		case 2:
			out = append(out, q[0]<<2|q[1]>>4)
		case 3:
			out = append(out, q[0]<<2|q[1]>>4, q[1]<<4|q[2]>>2)
		case 4:
			out = append(out, q[0]<<2|q[1]>>4, q[1]<<4|q[2]>>2, q[2]<<6|q[3])
		}
		n = 0
	}
scan:
	for i := 0; i < len(s); i++ {
		if r.tick() {
			return "", false
		}
		c := s[i]
		v := base64Value(c)
		switch {
		case v >= 0:
			q[n] = byte(v & 0x3f)
			n++
			if n == 4 {
				flush()
			}
		case c == '=':
			flush()
		case isSpace(c) || ignoreGarbage:
		default:
			break scan
		}
	}
	flush()
	return string(out), len(out) > 0
}

// decodeBase32Tool decodes as GNU base32 -d does, with the RFC 4648
// alphabet: it writes what it decoded before the first invalid byte and
// decodes a final partial group; with ignoreGarbage (-i) it skips invalid
// bytes instead. Whitespace is skipped and padding ends a group.
func decodeBase32Tool(s string, ignoreGarbage bool, r *run) (string, bool) {
	out := make([]byte, 0, len(s)/8*5+5)
	acc, bits := uint16(0), 0
scan:
	for i := 0; i < len(s); i++ {
		if r.tick() {
			return "", false
		}
		c := s[i]
		switch {
		case 'A' <= c && c <= 'Z', '2' <= c && c <= '7':
			v := c - 'A'
			if c <= '7' {
				v = c - '2' + 26
			}
			// Only the last 13 bits are ever read: up to 7 pending and 5 new.
			acc = (acc<<5 | uint16(v)) & 0x1fff
			bits += 5
			if bits >= 8 {
				bits -= 8
				out = append(out, byte(acc>>bits&0xff))
			}
		case c == '=':
			acc, bits = 0, 0
		case isSpace(c) || ignoreGarbage:
		default:
			break scan
		}
	}
	return string(out), len(out) > 0
}

// xxdReverse follows the loop xxd -r uses to read hex (huntype in xxd.c).
// In plain mode (-p) whitespace is skipped; otherwise each line is an
// offset, then at most cols bytes of hex, and bytes land at their offsets
// as they do in a file xxd writes, so reordered lines cannot scramble the
// script. Lines whose offset lies beyond the room left in MaxBytes are
// kept apart, in line order, and follow the image: no later line may
// overwrite them, or a decoy at offset 0 would hide a far payload.
// Leading garbage on a line is ignored, a non-hex byte breaks a pending
// digit pair, and three non-hex bytes in a row end the line.
func xxdReverse(s string, plain bool, cols int, r *run) (string, bool) {
	var out, far []byte
	n1, n2, n3 := -1, 0, 0
	p := cols
	ignore := true
	off, at := 0, 0
	beyond := false
	put := func(b byte) {
		if beyond {
			far = append(far, b)
			return
		}
		if len(out) < at {
			out = append(out, make([]byte, at-len(out))...)
		}
		if at < len(out) {
			out[at] = b
		} else {
			out = append(out, b)
		}
		at++
	}
	for i := 0; i < len(s); i++ {
		if r.tick() {
			return "", false
		}
		c := s[i]
		if c == '\r' || plain && (c == ' ' || c == '\n' || c == '\t') {
			continue
		}
		n3, n2, n1 = n2, n1, hexNibble(c)
		if n1 < 0 && ignore {
			continue
		}
		ignore = false
		if !plain && p >= cols {
			if n1 >= 0 {
				if off <= r.room() {
					off = off<<4 | n1
				}
				continue
			}
			p = 0
			at, beyond = off, off > r.room()
			continue
		}
		switch {
		case n1 >= 0 && n2 >= 0:
			put(byte((n2<<4 | n1) & 0xff))
			n1 = -1
			if !plain {
				if p++; p >= cols {
					i, c = skipLine(s, i)
				}
			}
		case n1 < 0 && n2 < 0 && n3 < 0:
			i, c = skipLine(s, i)
		}
		if c == '\n' {
			p = cols
			ignore = true
			off = 0
		}
	}
	out = append(out, far...)
	return string(out), len(out) > 0
}

// skipLine returns the offset of the newline that ends the line holding
// offset i, and the byte there, or len(s) and 0.
func skipLine(s string, i int) (int, byte) {
	if k := strings.IndexByte(s[i:], '\n'); k >= 0 {
		return i + k, '\n'
	}
	return len(s), 0
}

func hexNibble(c byte) int {
	switch {
	case '0' <= c && c <= '9':
		return int(c - '0')
	case 'a' <= c && c <= 'f':
		return int(c-'a') + 10
	case 'A' <= c && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

// decodeBase64 decodes standard or URL-safe base64 with or without
// padding, ignoring whitespace. It is strict, for the generic scans: any
// other byte fails the decode.
func decodeBase64(s string, r *run) (string, bool) {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if r.tick() {
			return "", false
		}
		if c := s[i]; !isSpace(c) {
			b = append(b, c)
		}
	}
	for len(b) > 0 && b[len(b)-1] == '=' {
		b = b[:len(b)-1]
	}
	std := bytes.ContainsAny(b, "+/")
	url := bytes.ContainsAny(b, "-_")
	if len(b) == 0 || std && url || r.tick() {
		return "", false
	}
	enc := base64.RawStdEncoding
	if url {
		enc = base64.RawURLEncoding
	}
	out := make([]byte, enc.DecodedLen(len(b)))
	n, err := enc.Decode(out, b)
	if err != nil {
		return "", false
	}
	return string(out[:n]), true
}

func isHexDigit(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

// isHexText reports whether s is hex digits, possibly split by whitespace.
func isHexText(s string) bool {
	digits := 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case isHexDigit(c):
			digits++
		case !isSpace(c):
			return false
		}
	}
	return digits >= 2
}

// decodeHex decodes plain hex as xxd -r -p reads it: whitespace is ignored
// and a trailing odd digit is dropped.
func decodeHex(s string, r *run) (string, bool) {
	digits := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if r.tick() {
			return "", false
		}
		switch c := s[i]; {
		case isHexDigit(c):
			digits = append(digits, c)
		case !isSpace(c):
			return "", false
		}
	}
	if len(digits) < 2 {
		return "", false
	}
	digits = digits[:len(digits)&^1]
	out := make([]byte, len(digits)/2)
	if _, err := hex.Decode(out, digits); err != nil {
		return "", false
	}
	return string(out), true
}

// reverseLines reverses the characters of each line, as rev does.
func reverseLines(s string, r *run) (string, bool) {
	s = strings.ToValidUTF8(s, "\uFFFD")
	var b strings.Builder
	b.Grow(len(s))
	for line := range strings.SplitAfterSeq(s, "\n") {
		if r.tick() {
			return "", false
		}
		body, nl := strings.CutSuffix(line, "\n")
		for i := len(body); i > 0; {
			if r.tick() {
				return "", false
			}
			_, size := utf8.DecodeLastRuneInString(body[:i])
			b.WriteString(body[i-size : i])
			i -= size
		}
		if nl {
			b.WriteByte('\n')
		}
	}
	return b.String(), true
}

type escMode uint8

const (
	escANSI   escMode = iota // $'...'
	escFormat                // printf format strings
	escEcho                  // echo -e
	escB                     // printf %b arguments
)

// unescape expands the backslash escapes of s as mode reads them. Octal is
// \nnn in $'...' and printf formats, only \0nnn for echo -e, and either
// for printf %b, as bash reads them. numeric
// reports an escape that names a character by its code, the form used to
// hide text; stop reports the \c that ends echo output.
func unescape(s string, mode escMode, r *run) (out string, numeric, stop bool) {
	if strings.IndexByte(s, '\\') < 0 {
		return s, false, false
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); {
		if r.tick() {
			break
		}
		c := s[i]
		if c != '\\' || i+1 == len(s) {
			b = append(b, c)
			i++
			continue
		}
		e := s[i+1]
		i += 2
		switch e {
		case 'a':
			b = append(b, '\a')
		case 'b':
			b = append(b, '\b')
		case 'e', 'E':
			b = append(b, 0x1b)
		case 'f':
			b = append(b, '\f')
		case 'n':
			b = append(b, '\n')
		case 'r':
			b = append(b, '\r')
		case 't':
			b = append(b, '\t')
		case 'v':
			b = append(b, '\v')
		case '\\', '\'', '"', '?':
			b = append(b, e)
		case 'c':
			switch {
			case mode == escEcho || mode == escB:
				return string(b), numeric, true
			case mode == escANSI && i < len(s):
				b = append(b, s[i]&0x1f)
				i++
			default:
				b = append(b, '\\', 'c')
			}
		case 'x', 'u', 'U':
			width := 2
			switch e {
			case 'u':
				width = 4
			case 'U':
				width = 8
			}
			v, n := digitsValue(s[i:], width, 16)
			switch {
			case n == 0:
				b = append(b, '\\', e)
			case e == 'x':
				b = append(b, byte(v&0xff))
			case v > unicode.MaxRune:
				b = utf8.AppendRune(b, utf8.RuneError)
			default:
				b = utf8.AppendRune(b, rune(v))
			}
			i += n
			numeric = numeric || n > 0
		case '0', '1', '2', '3', '4', '5', '6', '7':
			if mode == escEcho && e != '0' {
				b = append(b, '\\', e)
				continue
			}
			if mode == escEcho || mode == escB && e == '0' {
				v, n := digitsValue(s[i:], 3, 8)
				b = append(b, byte(v&0xff))
				i += n
			} else {
				// Like bash, keep the low 8 bits of values such as \777.
				v, n := digitsValue(s[i-1:], 3, 8)
				b = append(b, byte(v&0xff))
				i += n - 1
			}
			numeric = true
		default:
			b = append(b, '\\', e)
		}
	}
	return string(b), numeric, false
}

// digitsValue reads up to width digits of base from the start of s.
func digitsValue(s string, width int, base uint64) (v uint64, n int) {
	for n < width && n < len(s) {
		c := s[n]
		var d uint64
		switch {
		case '0' <= c && c <= '9':
			d = uint64(c - '0')
		case 'a' <= c && c <= 'f':
			d = uint64(c-'a') + 10
		case 'A' <= c && c <= 'F':
			d = uint64(c-'A') + 10
		default:
			return v, n
		}
		if d >= base {
			return v, n
		}
		v = v*base + d
		n++
	}
	return v, n
}

// printfOutput returns what printf prints for format and args, reusing the
// format while arguments remain as printf does. numeric reports escapes
// that name characters by code. ok is false when time ran out or the output
// outgrew MaxBytes.
func printfOutput(format string, args []string, r *run) (out string, numeric, ok bool) {
	var b []byte
	next := 0
	arg := func() string {
		if next < len(args) {
			next++
			return args[next-1]
		}
		return ""
	}
rounds:
	for {
		round := next
		for i := 0; i < len(format); {
			if r.tick() {
				return "", false, false
			}
			if len(b) > r.room() {
				r.full = true
				return "", false, false
			}
			k := strings.IndexByte(format[i:], '%')
			if k < 0 {
				k = len(format) - i
			}
			lit, num, _ := unescape(format[i:i+k], escFormat, r)
			b = append(b, lit...)
			numeric = numeric || num
			i += k
			if i == len(format) {
				break
			}
			j := i + 1
			for j < len(format) && strings.IndexByte("-+ #0'", format[j]) >= 0 {
				j++
			}
			for j < len(format) && (format[j] == '*' || format[j] == '.' || '0' <= format[j] && format[j] <= '9') {
				if format[j] == '*' {
					arg()
				}
				j++
			}
			if j == len(format) {
				b = append(b, format[i:]...)
				break
			}
			switch conv := format[j]; conv {
			case '%':
				b = append(b, '%')
			case 'b':
				s, num, stop := unescape(arg(), escB, r)
				b = append(b, s...)
				numeric = numeric || num
				if stop {
					break rounds
				}
			case 'c':
				if a := arg(); a != "" {
					b = append(b, a[0])
				}
			case 's', 'q', 'Q', 'd', 'i', 'o', 'u', 'x', 'X', 'e', 'E', 'f', 'F', 'g', 'G', 'a', 'A':
				b = append(b, arg()...)
			default:
				b = append(b, format[i:j+1]...)
			}
			i = j + 1
		}
		if next == round || next == len(args) {
			break
		}
	}
	if len(b) > r.room() {
		r.full = true
		return "", false, false
	}
	return string(b), numeric, true
}

// echoOutput returns what echo prints for args, honouring -n, -e and -E,
// and whether an escape named a character by its code.
func echoOutput(args []word, r *run) (out string, numeric bool) {
	esc := false
	i := 0
	for ; i < len(args); i++ {
		v := args[i].val
		if len(v) < 2 || v[0] != '-' || strings.Trim(v[1:], "neE") != "" {
			break
		}
		for _, c := range v[1:] {
			switch c {
			case 'e':
				esc = true
			case 'E':
				esc = false
			}
		}
	}
	vals := make([]string, 0, len(args)-i)
	for _, a := range args[i:] {
		vals = append(vals, a.val)
	}
	out = strings.Join(vals, " ")
	if esc {
		out, numeric, _ = unescape(out, escEcho, r)
	}
	return out, numeric
}

// shellSafe holds the bytes that need no quoting in a shell word.
const shellSafe = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-./:=@%+,"

// requote renders s as a shell word.
func requote(s string) string {
	if s == "" {
		return "''"
	}
	for i := 0; i < len(s); i++ {
		if strings.IndexByte(shellSafe, s[i]) < 0 {
			return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
		}
	}
	return s
}

// ansiLayer is text with every $'...' replaced by its value, when one of
// them names characters by code.
func ansiLayer(text string, spans []span, r *run) (cand, bool) {
	first := -1
	for _, s := range spans {
		if s.numeric {
			first = s.start
			break
		}
	}
	if first < 0 {
		return cand{}, false
	}
	var b strings.Builder
	last := 0
	for _, s := range spans {
		if r.tick() {
			return cand{}, false
		}
		b.WriteString(text[last:s.start])
		b.WriteString(requote(s.val))
		last = s.end
	}
	b.WriteString(text[last:])
	return cand{via: ViaANSIC, text: b.String(), pos: first}, true
}

// hexRunLayer is text with every \xHH escape outside $'...' decoded in
// place; they hide text from echo -e, printf and interpreters alike.
func hexRunLayer(text string, spans []span, r *run) (cand, bool) {
	var b strings.Builder
	first := -1
	si := 0
	for i := 0; i < len(text); {
		if r.tick() {
			return cand{}, false
		}
		for si < len(spans) && spans[si].end <= i {
			si++
		}
		if si < len(spans) && i >= spans[si].start {
			b.WriteString(text[i:spans[si].end])
			i = spans[si].end
			continue
		}
		if text[i] != '\\' {
			b.WriteByte(text[i])
			i++
			continue
		}
		k := 1
		for i+k < len(text) && text[i+k] == '\\' {
			k++
		}
		// Of a run of backslashes only an odd last one escapes what follows.
		b.WriteString(text[i : i+k-1])
		i += k - 1
		if k%2 == 0 {
			b.WriteByte('\\')
			i++
			continue
		}
		n := 0
		for i+n+2 < len(text) && text[i+n] == '\\' && text[i+n+1] == 'x' && isHexDigit(text[i+n+2]) {
			v, d := digitsValue(text[i+n+2:], 2, 16)
			b.WriteByte(byte(v & 0xff))
			n += 2 + d
		}
		if n == 0 {
			b.WriteByte('\\')
			i++
			continue
		}
		if first < 0 {
			first = i
		}
		i += n
	}
	if first < 0 {
		return cand{}, false
	}
	return cand{via: ViaHex, text: b.String(), pos: first, generic: true}, true
}

// urlStop ends a token for urlLayer: whitespace, quotes and shell
// operators.
const urlStop = " \t\n\r'\"`;|&<>()"

// printfConversions are the conversion letters of printf formats.
const printfConversions = "diouxXeEfFgGaAcsb"

// isUnreserved reports the characters RFC 3986 never needs to escape; an
// escape of one of them only hides text.
func isUnreserved(c byte) bool {
	return isAlnum(c) || c == '-' || c == '.' || c == '_' || c == '~'
}

func isAlnum(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9'
}

// urlLayer is text with %XX escapes decoded in place, in every token that
// has at least minURLEscapes of them or escapes an unreserved character.
func urlLayer(text string, r *run) (cand, bool) {
	var b strings.Builder
	first := -1
	for i := 0; i < len(text); {
		if r.tick() {
			return cand{}, false
		}
		if strings.IndexByte(urlStop, text[i]) >= 0 {
			b.WriteByte(text[i])
			i++
			continue
		}
		j := i
		for j < len(text) && strings.IndexByte(urlStop, text[j]) < 0 && !r.tick() {
			j++
		}
		if r.late {
			// The token may be cut short, even empty.
			return cand{}, false
		}
		tok := text[i:j]
		urlish := strings.Contains(tok, "://") || tok[0] == '/' || strings.HasPrefix(tok, "./")
		escapes := 0
		hiding := false
		for k := 0; k+2 < len(tok); k++ {
			if tok[k] != '%' || !isHexDigit(tok[k+1]) || !isHexDigit(tok[k+2]) {
				continue
			}
			// %30s or %-10s is a printf or awk field width, not an escape.
			// Outside a URL or path, %63s and the like therefore stay
			// encoded; that gap is accepted to keep format strings quiet.
			if !urlish && k+3 < len(tok) && strings.IndexByte(printfConversions, tok[k+3]) >= 0 {
				continue
			}
			escapes++
			v, _ := digitsValue(tok[k+1:], 2, 16)
			hiding = hiding || isUnreserved(byte(v&0xff))
		}
		if escapes < minURLEscapes && !hiding {
			b.WriteString(tok)
			i = j
			continue
		}
		if first < 0 {
			first = i
		}
		for k := 0; k < len(tok); {
			if tok[k] == '%' && k+2 < len(tok) && isHexDigit(tok[k+1]) && isHexDigit(tok[k+2]) {
				v, _ := digitsValue(tok[k+1:], 2, 16)
				b.WriteByte(byte(v & 0xff))
				k += 3
				continue
			}
			b.WriteByte(tok[k])
			k++
		}
		i = j
	}
	if first < 0 {
		return cand{}, false
	}
	return cand{via: ViaURL, text: b.String(), pos: first, generic: true}, true
}

func isBase64Char(c byte) bool {
	return isAlnum(c) || c == '+' || c == '/' || c == '-' || c == '_'
}

// minPaddedBase64 is the shortest padded run decoded on sight: padding is
// a strong sign of base64, so shorter runs than minBase64Run qualify.
const minPaddedBase64 = 8

// base64Runs decodes every run of at least minBase64Run base64 characters
// in text, and every correctly padded run of at least minPaddedBase64.
func base64Runs(text string, r *run) []cand {
	var out []cand
	for i := 0; i < len(text); {
		if r.tick() {
			break
		}
		if !isBase64Char(text[i]) {
			i++
			continue
		}
		j := i
		for j < len(text) && isBase64Char(text[j]) && !r.tick() {
			j++
		}
		if r.late {
			break
		}
		end := j
		for end < len(text) && end-j < 2 && text[end] == '=' {
			end++
		}
		padded := end > j && end-i >= minPaddedBase64 && (end-i)%4 == 0 && (end == len(text) || !isAlnum(text[end]))
		if j-i >= minBase64Run || padded {
			if (j-i)*3/4 > r.room() {
				r.full = true
			} else if s, ok := decodeBase64(text[i:end], r); ok {
				out = append(out, cand{via: ViaBase64, text: s, pos: i, generic: true})
			}
		}
		i = end
	}
	return out
}

// decodeCalls name functions that decode base64, in lower case.
var decodeCalls = []string{"b64decode", "atob", "base64.decode", "frombase64string"}

// decodeCallArgs decodes the quoted base64 argument of a call to one of
// decodeCalls, however short.
func decodeCallArgs(text string, r *run) []cand {
	lower := []byte(text)
	for i, c := range lower {
		if r.tick() {
			return nil
		}
		if 'A' <= c && c <= 'Z' {
			lower[i] = c + 'a' - 'A'
		}
	}
	var out []cand
	for _, name := range decodeCalls {
		for from := 0; from < len(lower) && !r.tick(); {
			k := bytes.Index(lower[from:], []byte(name))
			if k < 0 {
				break
			}
			j := from + k + len(name)
			from = j
			if name == "base64.decode" && bytes.HasPrefix(lower[j:], []byte("64")) {
				j += 2
			}
			for j < len(text) && (text[j] == ' ' || text[j] == '(') {
				j++
			}
			if j+1 < len(text) && (text[j] == 'b' || text[j] == 'B') && strings.IndexByte("'\"", text[j+1]) >= 0 {
				j++
			}
			if j >= len(text) || strings.IndexByte("'\"`", text[j]) < 0 {
				continue
			}
			start := j + 1
			end := start
			for end < len(text) && (isBase64Char(text[end]) || text[end] == '=') {
				end++
			}
			if end-start < 4 {
				continue
			}
			if s, ok := decodeBase64(text[start:end], r); ok {
				out = append(out, cand{via: ViaBase64, text: s, pos: start, generic: true})
			}
		}
	}
	return out
}

// minHexRun is the shortest run of bare hex digits decoded on sight.
const minHexRun = 16

// hexRuns decodes every even run of at least minHexRun hex digits that
// stands alone or follows 0x, such as the argument of bytes.fromhex.
func hexRuns(text string, r *run) []cand {
	var out []cand
	for i := 0; i < len(text); {
		if r.tick() {
			break
		}
		if !isHexDigit(text[i]) {
			i++
			continue
		}
		j := i
		for j < len(text) && isHexDigit(text[j]) && !r.tick() {
			j++
		}
		if r.late {
			break
		}
		alone := (i == 0 || !isWordByte(text[i-1]) || i >= 2 && text[i-2] == '0' && (text[i-1] == 'x' || text[i-1] == 'X')) &&
			(j == len(text) || !isWordByte(text[j]))
		if alone && j-i >= minHexRun && (j-i)%2 == 0 {
			if s, ok := decodeHex(text[i:j], r); ok {
				out = append(out, cand{via: ViaHex, text: s, pos: i, generic: true})
			}
		}
		i = j
	}
	return out
}

func isWordByte(c byte) bool { return isAlnum(c) || c == '_' }
