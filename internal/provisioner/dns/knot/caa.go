package knot

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// maxCAATagLen is the longest tag RFC 8659 section 4.1 allows.
const maxCAATagLen = 15

// caaRecord is the RDATA of a CAA record (RFC 8659): flags, a property tag
// and the property value's raw bytes.
type caaRecord struct {
	flags uint8
	tag   string
	value []byte
}

// parseCAA reads CAA RDATA in presentation form: flags, tag, then the value
// quoted or as one bare word. knotc zone-set hands the data to Knot's zone
// file scanner, which reads an unquoted ";" as a comment and a parenthesis as
// a line group and so silently changes the record. parseCAA accepts only
// data that scanner reads exactly as written, and refuses everything else.
func parseCAA(data string) (caaRecord, error) {
	if strings.ContainsAny(data, "\r\n") {
		return caaRecord{}, errors.New("line break in record data")
	}
	s := strings.TrimLeft(data, " \t")
	flagsField, s := cutField(s)
	if flagsField == "" {
		return caaRecord{}, errors.New("missing flags")
	}
	if !allDigits(flagsField) {
		return caaRecord{}, fmt.Errorf("flags %q are not a number from 0 to 255", flagsField)
	}
	flags, err := strconv.ParseUint(flagsField, 10, 8)
	if err != nil {
		return caaRecord{}, fmt.Errorf("flags %q are not a number from 0 to 255", flagsField)
	}
	tag, s := cutField(s)
	if tag == "" {
		return caaRecord{}, errors.New("missing tag")
	}
	if len(tag) > maxCAATagLen || !allAlphanumeric(tag) {
		return caaRecord{}, fmt.Errorf("tag %q is not 1 to %d letters and digits", tag, maxCAATagLen)
	}
	if s == "" {
		return caaRecord{}, errors.New("missing value")
	}
	var value []byte
	if s[0] == '"' {
		value, s, err = readQuoted(s[1:])
	} else {
		value, s, err = readBare(s)
	}
	if err != nil {
		return caaRecord{}, err
	}
	if strings.TrimLeft(s, " \t") != "" {
		return caaRecord{}, errors.New("text after the value; quote a value that contains spaces")
	}
	return caaRecord{flags: uint8(flags), tag: tag, value: value}, nil
}

// String renders the record the way knotc zone-read prints it: decimal
// flags, the tag as written, and the value quoted by writeQuoted.
func (c caaRecord) String() string {
	var b strings.Builder
	b.WriteString(strconv.Itoa(int(c.flags)))
	b.WriteByte(' ')
	b.WriteString(c.tag)
	b.WriteByte(' ')
	writeQuoted(&b, c.value)
	return b.String()
}

// writeQuoted writes value as a quoted string the way Knot prints one: '"'
// and '\' escaped and every byte outside printable ASCII written as \DDD.
func writeQuoted(b *strings.Builder, value []byte) {
	b.WriteByte('"')
	for _, ch := range value {
		switch {
		case ch == '"' || ch == '\\':
			b.WriteByte('\\')
			b.WriteByte(ch)
		case ch >= 0x20 && ch < 0x7f:
			b.WriteByte(ch)
		default:
			fmt.Fprintf(b, `\%03d`, ch)
		}
	}
	b.WriteByte('"')
}

// canonicalCAA returns data in the form Knot prints it, or ok false when
// data is not a CAA record parseCAA accepts.
func canonicalCAA(data string) (string, bool) {
	c, err := parseCAA(data)
	if err != nil {
		return "", false
	}
	return c.String(), true
}

// cutField splits off the first field of s, ending at a space or tab, and
// returns it with the rest of s after the blanks that follow it.
func cutField(s string) (field, rest string) {
	end := strings.IndexAny(s, " \t")
	if end < 0 {
		return s, ""
	}
	return s[:end], strings.TrimLeft(s[end:], " \t")
}

// readQuoted reads a quoted value up to its closing quote. s starts after
// the opening quote.
func readQuoted(s string) (value []byte, rest string, err error) {
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case ch == '"':
			return value, s[i+1:], nil
		case ch == '\\':
			b, n, err := readEscape(s[i+1:])
			if err != nil {
				return nil, "", err
			}
			value = append(value, b)
			i += n
		case ch < 0x20 && ch != '\t', ch == 0x7f:
			return nil, "", fmt.Errorf("control character %#x in the value; write it as \\DDD", ch)
		default:
			value = append(value, ch)
		}
	}
	return nil, "", errors.New("value has no closing quote")
}

// readBare reads an unquoted value up to the next space or tab.
func readBare(s string) (value []byte, rest string, err error) {
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case ch == ' ' || ch == '\t':
			return value, s[i:], nil
		case ch == '\\':
			b, n, err := readEscape(s[i+1:])
			if err != nil {
				return nil, "", err
			}
			value = append(value, b)
			i += n
		case ch == '"' || ch == ';' || ch == '(' || ch == ')':
			return nil, "", fmt.Errorf("unquoted %q in the value; quote the value", ch)
		case ch < 0x20 || ch == 0x7f:
			return nil, "", fmt.Errorf("control character %#x in the value; write it as \\DDD", ch)
		default:
			value = append(value, ch)
		}
	}
	return value, "", nil
}

// readEscape reads the escape after a backslash: \DDD is the byte with that
// decimal value, any other character stands for itself. It returns the byte
// and how many characters of s it used.
func readEscape(s string) (byte, int, error) {
	if s == "" {
		return 0, 0, errors.New("backslash at the end of the value")
	}
	if s[0] < '0' || s[0] > '9' {
		if s[0] < 0x20 || s[0] == 0x7f {
			return 0, 0, fmt.Errorf("control character %#x in the value; write it as \\DDD", s[0])
		}
		return s[0], 1, nil
	}
	if len(s) < 3 || !allDigits(s[:3]) {
		return 0, 0, errors.New(`a \DDD escape needs three digits`)
	}
	n, err := strconv.ParseUint(s[:3], 10, 8)
	if err != nil {
		return 0, 0, fmt.Errorf(`escape \%s is above 255`, s[:3])
	}
	return byte(n), 3, nil
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

func allAlphanumeric(s string) bool {
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if (ch < '0' || ch > '9') && (ch < 'a' || ch > 'z') && (ch < 'A' || ch > 'Z') {
			return false
		}
	}
	return s != ""
}
