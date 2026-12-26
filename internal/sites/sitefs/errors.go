// Package sitefs keeps the versions of a static site in a tenant's home:
// sites/<domain>/releases/<id>, beside the link to the live one. The file
// worker runs it as the tenant, so the kernel applies the tenant's quota and
// permissions; nothing here runs as root.
package sitefs

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Code names a mistake of the customer that a deploy reports to the panel.
type Code string

// Codes of customer mistakes, shared with the panel.
const (
	CodeBadArchive       Code = "bad_archive"
	CodeChecksumMismatch Code = "checksum_mismatch"
	CodeMissingIndex     Code = "missing_index"
	CodeLimitExceeded    Code = "limit_exceeded"
	CodeQuotaExceeded    Code = "quota_exceeded"
	CodeConfigInvalid    Code = "config_invalid"
	CodeRulesRejected    Code = "rules_rejected"
	CodeReleaseMissing   Code = "release_missing"
	CodeReleaseLive      Code = "release_live"
	CodeUploadLost       Code = "upload_lost"
	CodePathConflict     Code = "path_conflict"
	// CodeRevisionIncomplete comes with Error.Paths and Error.Count.
	CodeRevisionIncomplete Code = "revision_incomplete"
)

// Known reports whether c is one of the codes above.
func (c Code) Known() bool {
	switch c {
	case CodeBadArchive, CodeChecksumMismatch, CodeMissingIndex, CodeLimitExceeded,
		CodeQuotaExceeded, CodeConfigInvalid, CodeRulesRejected, CodeReleaseMissing,
		CodeReleaseLive, CodeUploadLost, CodePathConflict, CodeRevisionIncomplete:
		return true
	}
	return false
}

// Error is a mistake of the customer, with a message meant for them. Any
// other error of this package is a failure worth a retry.
type Error struct {
	Code    Code   `json:"code"`
	Message string `json:"message"`
	// Line is the line of pidgin.toml the mistake is on, 0 when none.
	Line int `json:"line,omitempty"`
	// Paths are the first files, sorted, whose content an incomplete revision
	// lacks, at most maxErrorPaths, and Count is how many there are. Both are
	// empty when all it lists is there and it had more than a manifest holds.
	Paths []string `json:"paths,omitempty"`
	Count int      `json:"count,omitempty"`
}

const maxErrorPaths = 20

// CheckPaths refuses paths and a count that no run of ours answers, for the
// agent, which does not trust the worker.
func (e *Error) CheckPaths() error {
	if e.Code != CodeRevisionIncomplete {
		if len(e.Paths) > 0 || e.Count != 0 {
			return fmt.Errorf("code %s with paths", e.Code)
		}
		return nil
	}
	if e.Count > MaxEntries || len(e.Paths) != min(e.Count, maxErrorPaths) {
		return fmt.Errorf("%d paths of %d files", len(e.Paths), e.Count)
	}
	last := ""
	for _, p := range e.Paths {
		if clean, err := cleanPath(p); err != nil || clean != p || p <= last {
			return fmt.Errorf("path %s", quote(p))
		}
		last = p
	}
	return nil
}

func (e *Error) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("%s: line %d: %s", e.Code, e.Line, e.Message)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

func refuse(code Code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// quotaShort refuses a version that would not fit without any history either.
func quotaShort(missing uint64) error {
	const mib = 1 << 20
	return refuse(CodeQuotaExceeded, "The account needs %s MiB more disk space for this version, even without its earlier versions; delete something or get more space, and try again.",
		formatCount((missing+mib-1)/mib))
}

// quoteLimit is how many characters of a name a message quotes.
const quoteLimit = 64

// quote shows a name from the archive in a message: quoted, with control
// characters and invalid UTF-8 escaped, cut after quoteLimit characters,
// never inside one.
func quote(s string) string {
	n := 0
	for i := range s {
		if n == quoteLimit {
			q := strconv.Quote(s[:i])
			return q[:len(q)-1] + `..."`
		}
		n++
	}
	return strconv.Quote(s)
}

// cut shortens s to at most n bytes, never inside a character, marking
// that something was left out.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	const more = "..."
	end := n - len(more)
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end] + more
}

// formatBytes writes a limit the way a customer reads it.
func formatBytes(n uint64) string {
	for _, u := range []struct {
		size uint64
		name string
	}{{1 << 30, "GiB"}, {1 << 20, "MiB"}, {1 << 10, "KiB"}} {
		if n >= u.size && n%u.size == 0 {
			return formatCount(n/u.size) + " " + u.name
		}
	}
	return formatCount(n) + " bytes"
}

// formatCount groups the digits of n by thousands.
func formatCount(n uint64) string {
	s := strconv.FormatUint(n, 10)
	var b strings.Builder
	for i, c := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(c)
	}
	return b.String()
}
