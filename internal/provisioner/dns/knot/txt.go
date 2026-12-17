package knot

import (
	"errors"
	"math"
	"strings"
)

// maxTXTStringLen is the longest character-string RFC 1035 section 3.3.14
// allows in a TXT record.
const maxTXTStringLen = 255

// knotc sends the rendered RDATA in one length-prefixed control field.
// It is always larger than wire RDATA: even an empty string needs two
// quotes in place of its single length byte. This bound covers both.
const maxTXTDataLen = math.MaxUint16

// canonicalTXT reads and renders TXT data in the form knotc zone-read prints.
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
func canonicalTXT(data string) (string, error) {
	var b strings.Builder
	s := strings.TrimLeft(data, " \t")
	if !strings.HasPrefix(s, `"`) {
		if err := writeTXTString(&b, []byte(data)); err != nil {
			return "", err
		}
		return b.String(), nil
	}
	if strings.ContainsAny(data, "\r\n") {
		return "", errors.New("line break in record data")
	}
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
			return "", err
		}
		if err := writeTXTString(&b, str); err != nil {
			return "", err
		}
		s = strings.TrimLeft(s, " \t")
	}
	return b.String(), nil
}

// writeTXTString preserves empty strings and checks the actual size after
// splitting and escaping each chunk, including quotes and separators.
func writeTXTString(b *strings.Builder, value []byte) error {
	for {
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		n := min(len(value), maxTXTStringLen)
		writeQuoted(b, value[:n])
		if b.Len() > maxTXTDataLen {
			return errors.New("TXT data exceeds 65535 bytes after quoting for Knot")
		}
		value = value[n:]
		if len(value) == 0 {
			return nil
		}
	}
}
