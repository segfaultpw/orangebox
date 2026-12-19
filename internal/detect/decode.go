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

// decodeBase64 decodes standard or URL-safe base64 with or without
// padding, ignoring whitespace as base64 -d does with wrapped input.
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
	if !utf8.ValidString(s) {
		return "", false
	}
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
	escEcho                  // echo -e and printf %b arguments
)

// unescape expands the backslash escapes of s as mode reads them. numeric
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
			case mode == escEcho:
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
			if mode == escEcho {
				if e != '0' {
					b = append(b, '\\', e)
					continue
				}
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
				s, num, stop := unescape(arg(), escEcho, r)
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

// echoOutput returns what echo prints for args, honouring -n, -e and -E.
func echoOutput(args []word, r *run) string {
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
	s := strings.Join(vals, " ")
	if esc {
		s, _, _ = unescape(s, escEcho, r)
	}
	return s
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
	return cand{via: ViaHex, text: b.String(), pos: first}, true
}

// urlStop ends a token for urlLayer: whitespace, quotes and shell
// operators.
const urlStop = " \t\n\r'\"`;|&<>()"

// urlLayer is text with every token holding at least minURLEscapes %XX
// escapes decoded in place.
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
		escapes := 0
		for j < len(text) && strings.IndexByte(urlStop, text[j]) < 0 && !r.tick() {
			if text[j] == '%' && j+2 < len(text) && isHexDigit(text[j+1]) && isHexDigit(text[j+2]) {
				escapes++
			}
			j++
		}
		tok := text[i:j]
		if escapes < minURLEscapes {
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
	return cand{via: ViaURL, text: b.String(), pos: first}, true
}

func isBase64Char(c byte) bool {
	return 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '+' || c == '/' || c == '-' || c == '_'
}

// base64Runs decodes every run of at least minBase64Run base64 characters
// in text, wherever it appears.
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
		end := j
		for end < len(text) && end-j < 2 && text[end] == '=' {
			end++
		}
		if j-i >= minBase64Run {
			if (j-i)*3/4 > r.room() {
				r.full = true
			} else if s, ok := decodeBase64(text[i:end], r); ok {
				out = append(out, cand{via: ViaBase64, text: s, pos: i})
			}
		}
		i = end
	}
	return out
}
