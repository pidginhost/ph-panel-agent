package knot

import (
	"errors"
	"strings"
)

// maxTXTStringLen is the longest character-string RFC 1035 section 3.3.14
// allows in a TXT record.
const maxTXTStringLen = 255

// parseTXT reads TXT data into the record's character-strings.
//
// Data that starts with '"' (after blanks) is zone file text, as the
// panel's own records are: strings quoted or bare words, separated by
// blanks. knotc zone-set hands it to Knot's zone file scanner, so it is
// read strictly and data that scanner would read differently (an unquoted
// ';' or parenthesis, an unterminated string) is refused.
//
// Any other data is the record's text as a tenant typed it, one string.
//
// A string longer than 255 bytes is split into 255-byte strings, which
// receivers join back together.
func parseTXT(data string) ([][]byte, error) {
	s := strings.TrimLeft(data, " \t")
	if !strings.HasPrefix(s, `"`) {
		return splitTXTString([]byte(data)), nil
	}
	if strings.ContainsAny(data, "\r\n") {
		return nil, errors.New("line break in record data")
	}
	var out [][]byte
	for s != "" {
		var str []byte
		var err error
		if s[0] == '"' {
			str, s, err = readQuoted(s[1:])
			if err == nil && s != "" && s[0] != ' ' && s[0] != '\t' {
				err = errors.New("text right after a closing quote; separate strings with a space")
			}
		} else {
			str, s, err = readBare(s)
		}
		if err != nil {
			return nil, err
		}
		out = append(out, splitTXTString(str)...)
		s = strings.TrimLeft(s, " \t")
	}
	return out, nil
}

// splitTXTString splits s into strings of at most maxTXTStringLen bytes.
// An empty s stays one empty string.
func splitTXTString(s []byte) [][]byte {
	var out [][]byte
	for len(s) > maxTXTStringLen {
		out = append(out, s[:maxTXTStringLen])
		s = s[maxTXTStringLen:]
	}
	return append(out, s)
}

// canonicalTXT returns data in the form knotc zone-read prints it: every
// string quoted by writeQuoted, separated by one space. ok is false when
// parseTXT refuses data.
func canonicalTXT(data string) (string, bool) {
	strs, err := parseTXT(data)
	if err != nil {
		return "", false
	}
	var b strings.Builder
	for i, str := range strs {
		if i > 0 {
			b.WriteByte(' ')
		}
		writeQuoted(&b, str)
	}
	return b.String(), true
}
