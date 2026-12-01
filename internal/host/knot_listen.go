package host

import (
	"regexp"
	"strings"
)

var (
	// An active (uncommented) listen: directive within a section.
	knotActiveListenRe = regexp.MustCompile(`(?m)^[ \t]*listen:`)
	// A commented-out listen: directive. Excluding carriage returns
	// from the match preserves CRLF line endings when it is replaced.
	knotCommentedListenRe = regexp.MustCompile(`(?m)^[ \t]*#[ \t]*listen:[^\r\n]*`)
	// The top-level `server:` section header, optionally with an inline
	// comment, and any subsequent top-level configuration key.
	knotServerSectionRe = regexp.MustCompile(`(?m)^server:[ \t]*(?:#[^\r\n]*)?\r?$`)
	knotTopLevelKeyRe   = regexp.MustCompile(`(?m)^[A-Za-z0-9_-]+:`)
)

// patchKnotListen ensures knot.conf has an active `listen:` binding the
// given addresses. It is deliberately tolerant of changes to the
// shipped default's exact bytes across Knot releases (the previous
// exact-string match silently no-oped on a refreshed default, leaving
// knotd bound nowhere and answering REFUSED to every query):
//
//   - an already-active server listen: is left untouched — idempotent
//     across re-bootstraps and respectful of an operator-set binding;
//   - otherwise a commented-out server listen: line is replaced;
//   - otherwise a listen: is injected into the server: section (or a
//     minimal server: section is prepended if none exists).
//
// Knot also permits `listen:` in sections such as `control` and `xdp`.
// Those directives have different semantics and must not suppress or
// receive the authoritative DNS binding.
//
// It returns the (possibly unchanged) config and whether it changed.
func patchKnotListen(cfg string, binds []string) (string, bool) {
	if len(binds) == 0 {
		return cfg, false
	}
	listen := "    listen: [ " + strings.Join(binds, ", ") + " ]"
	newline := "\n"
	if strings.Contains(cfg, "\r\n") {
		newline = "\r\n"
	}

	serverLoc := knotServerSectionRe.FindStringIndex(cfg)
	if serverLoc == nil {
		return "server:" + newline + listen + newline + cfg, true
	}

	// Start after the server header's line ending, then stop at the next
	// top-level key so listen directives in other sections are ignored.
	serverBodyStart := serverLoc[1]
	if nextLine := strings.IndexByte(cfg[serverBodyStart:], '\n'); nextLine >= 0 {
		serverBodyStart += nextLine + 1
	}
	serverBodyEnd := len(cfg)
	if nextKey := knotTopLevelKeyRe.FindStringIndex(cfg[serverBodyStart:]); nextKey != nil {
		serverBodyEnd = serverBodyStart + nextKey[0]
	}
	serverBody := cfg[serverBodyStart:serverBodyEnd]

	if knotActiveListenRe.MatchString(serverBody) {
		return cfg, false
	}
	if loc := knotCommentedListenRe.FindStringIndex(serverBody); loc != nil {
		start := serverBodyStart + loc[0]
		end := serverBodyStart + loc[1]
		return cfg[:start] + listen + cfg[end:], true
	}

	prefix := ""
	if serverBodyStart == len(cfg) && !strings.HasSuffix(cfg, "\n") {
		prefix = newline
	}
	return cfg[:serverBodyStart] + prefix + listen + newline + cfg[serverBodyStart:], true
}
