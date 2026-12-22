package oneline

import (
	"fmt"
	"strings"
	"unicode"
)

// Of makes text safe for a log line: line breaks, other control
// characters and the invisible text-direction marks (which can disguise
// what a line says) become visible escapes such as \n, so a name or
// message sent by a PC or a person can't add a fake line to a log.
func Of(s string) string {
	if !strings.ContainsFunc(s, unsafeRune) {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case unsafeRune(r):
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func unsafeRune(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) || r == 0x2028 || r == 0x2029 || r == 0xfeff
}
