package fastcgi

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Length caps for values taken from FastCGI PARAMS (client controlled).
const (
	MaxHostLen   = 253
	MaxPathLen   = 256
	MaxScriptLen = 256
	MaxMethodLen = 16
	MaxRouteLen  = 128
)

// SanitizeLabel makes a client-controlled PARAMS value safe to use as a tag,
// log field or anchor label: ANSI escape sequences (ESC [ ... final / ESC ]
// ... BEL|ST / other ESC pairs) are removed whole, invalid UTF-8 bytes, control
// characters (C0, DEL, C1) and every non-printable rune (format/bidi/private
// use/unassigned) are dropped, and the result is cut to at most max BYTES on a
// rune boundary (never mid-rune). max <= 0 means no cap.
func SanitizeLabel(s string, max int) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		c := s[i]
		if c == 0x1b { // ESC: drop the whole escape sequence
			i = skipEscape(s, i)
			continue
		}
		r, w := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && w <= 1 {
			i++ // invalid UTF-8
			continue
		}
		i += w
		if !unicode.IsPrint(r) {
			continue
		}
		if max > 0 && b.Len()+w > max {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

// skipEscape returns the index just past the escape sequence starting at s[i]==ESC.
func skipEscape(s string, i int) int {
	i++ // ESC
	if i >= len(s) {
		return i
	}
	switch s[i] {
	case '[': // CSI: parameter/intermediate bytes then a final byte 0x40-0x7e
		i++
		for i < len(s) {
			c := s[i]
			i++
			if c >= 0x40 && c <= 0x7e {
				break
			}
		}
	case ']', 'P', '^', '_', 'X': // OSC/DCS/PM/APC/SOS: until BEL or ST (ESC \)
		i++
		for i < len(s) {
			if s[i] == 0x07 {
				i++
				break
			}
			if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '\\' {
				i += 2
				break
			}
			i++
		}
	default: // two-byte escape
		i++
	}
	return i
}

// SanitizePath returns the PATH of a request URI only: the query string and
// fragment (which carry tokens and PII) are dropped, then the result is
// sanitised and capped.
func SanitizePath(uri string, max int) string {
	if i := strings.IndexAny(uri, "?#"); i >= 0 {
		uri = uri[:i]
	}
	return SanitizeLabel(uri, max)
}

// SanitizeMethod accepts only an HTTP token made of upper/lower ASCII letters.
// Anything else (empty, long, control characters) yields "".
func SanitizeMethod(m string) string {
	if m == "" || len(m) > MaxMethodLen {
		return ""
	}
	for i := 0; i < len(m); i++ {
		c := m[i]
		if !(c >= 'A' && c <= 'Z') && !(c >= 'a' && c <= 'z') {
			return ""
		}
	}
	return m
}
