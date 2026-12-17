package siteconfig

import (
	"fmt"
	"net/url"
	"strings"
	"unicode"
)

// Excludes reports whether rel, a path relative to the published folder with
// / between names, is left out by one of the patterns. A pattern without / is
// matched against every name of the path, so it also leaves out what a folder
// of that name holds; any other pattern, and one that starts with /, is
// matched against the whole path. * stays within one name; ** as a whole name
// crosses folders, and a final /** matches what the folder holds, not the
// folder itself.
func (c *Config) Excludes(rel string) bool {
	if c == nil || len(c.Exclude) == 0 {
		return false
	}
	path := strings.Split(strings.TrimPrefix(rel, "/"), "/")
	for _, p := range c.Exclude {
		if excludeMatches(p, path) {
			return true
		}
	}
	return false
}

func excludeMatches(pattern string, path []string) bool {
	anchored := strings.HasPrefix(pattern, "/")
	pattern = strings.TrimPrefix(pattern, "/")
	if !anchored && !strings.Contains(pattern, "/") {
		for _, name := range path {
			if matchName(pattern, name) {
				return true
			}
		}
		return false
	}
	segs := strings.Split(pattern, "/")
	if last := len(segs) - 1; segs[last] == "**" {
		segs = append(segs[:last:last], "*", "**")
	}
	return matchSegments(segs, path)
}

// matchSegments matches names against a pattern where "**" stands for any
// number of names. On a mismatch it retries from the last "**" one name
// further, which is enough because every other pattern element matches
// exactly one name; the cost stays at most the product of the lengths.
func matchSegments(pat, path []string) bool {
	p, s := 0, 0
	star, mark := -1, 0
	for s < len(path) {
		switch {
		case p < len(pat) && pat[p] == "**":
			star, mark = p, s
			p++
		case p < len(pat) && matchName(pat[p], path[s]):
			p++
			s++
		case star >= 0:
			p = star + 1
			mark++
			s = mark
		default:
			return false
		}
	}
	for p < len(pat) && pat[p] == "**" {
		p++
	}
	return p == len(pat)
}

// matchName matches one name against a pattern where * stands for any run of
// bytes, with the same retry rule as matchSegments.
func matchName(pat, name string) bool {
	p, s := 0, 0
	star, mark := -1, 0
	for s < len(name) {
		switch {
		case p < len(pat) && pat[p] == '*':
			star, mark = p, s
			p++
		case p < len(pat) && pat[p] == name[s]:
			p++
			s++
		case star >= 0:
			p = star + 1
			mark++
			s = mark
		default:
			return false
		}
	}
	for p < len(pat) && pat[p] == '*' {
		p++
	}
	return p == len(pat)
}

// checkExclude returns why an exclude pattern is refused, or "".
func checkExclude(p string) string {
	if p == "" {
		return `exclude has an empty pattern; write a file name or a path such as "*.map".`
	}
	if encodedLen(p) > maxPathLen {
		return "an exclude pattern is longer than 512 characters; shorten it."
	}
	for _, r := range p {
		if strings.ContainsRune(`\?[]{}`, r) || !unicode.IsPrint(r) {
			return fmt.Sprintf("exclude pattern %s contains %q; only * and ** are wildcards and / separates folders.", quote(p), r)
		}
	}
	if strings.HasPrefix(p, "!") {
		return fmt.Sprintf("exclude pattern %s starts with !, but exclude cannot bring files back; list only what to leave out.", quote(p))
	}
	if p != "/" && strings.HasSuffix(p, "/") {
		return fmt.Sprintf("exclude pattern %s ends with /; to leave out a folder and what it holds, write %s.", quote(p), quote(p+"**"))
	}
	for _, seg := range strings.Split(strings.TrimPrefix(p, "/"), "/") {
		switch {
		case seg == "":
			return fmt.Sprintf("exclude pattern %s has an empty folder name; write each name between single slashes.", quote(p))
		case seg == "." || seg == "..":
			return fmt.Sprintf("exclude pattern %s contains . or ..; patterns start from the published folder.", quote(p))
		case seg != "**" && strings.Contains(seg, "**"):
			return fmt.Sprintf(`exclude pattern %s uses ** inside a name; ** must stand alone between slashes, as in "drafts/**".`, quote(p))
		}
	}
	return ""
}

// pathChars are the ASCII characters a path in from or for may hold besides
// letters and digits: those of RFC 3986 that need no escape in a path.
const pathChars = "/-._~!$&'()+,;=:@"

// checkRulePath returns why a from or for path is refused, or "". key names
// the setting in the message.
func checkRulePath(key, v string) string {
	if !strings.HasPrefix(v, "/") {
		return fmt.Sprintf(`%s must start with /, such as "/old-page".`, key)
	}
	if strings.Contains(v, "%") {
		return fmt.Sprintf("%s must not contain percent escapes such as %%20; write the plain character instead.", key)
	}
	if i := strings.IndexByte(v, '*'); i >= 0 && (i != len(v)-1 || v[i-1] != '/') {
		return fmt.Sprintf(`%s may use * only at the end, after a /, as in "/blog/*".`, key)
	}
	for _, r := range v {
		switch {
		case r == '*', r < unicode.MaxASCII && (isAlnum(r) || strings.ContainsRune(pathChars, r)):
		case r > unicode.MaxASCII && unicode.IsPrint(r):
		default:
			return fmt.Sprintf("%s may contain letters, digits, / and - . _ ~ ! $ & ' ( ) + , ; = : @, not %q.", key, r)
		}
	}
	if strings.Contains(v, "//") {
		return fmt.Sprintf("%s must not contain //; write each folder once.", key)
	}
	for _, seg := range strings.Split(v[1:], "/") {
		if seg == "." || seg == ".." {
			return fmt.Sprintf("%s must not contain /./ or /../ parts; write the path as the browser shows it.", key)
		}
	}
	if encodedLen(v) > maxPathLen {
		return fmt.Sprintf("%s is longer than 512 characters once percent-encoded; shorten it.", key)
	}
	return ""
}

// leadsBack reports whether a redirect to a path answers every request it
// matches with an address its own from matches again: a fixed target that from
// covers, or a target whose text before :splat already lies under from's
// folder. A target that only a crafted or empty :splat brings back, such as
// "/:splat" for "/en/*", is allowed: each hop removes a prefix, so the chain
// ends. to is percent-encoded and compared decoded, like from.
func leadsBack(from, to string) bool {
	if !strings.HasPrefix(to, "/") {
		return false
	}
	target := to
	if i := strings.IndexAny(target, "?#"); i >= 0 {
		target = target[:i]
	}
	if decoded, err := url.PathUnescape(target); err == nil {
		target = decoded
	}
	prefix, wild := strings.CutSuffix(from, "/*")
	if !wild {
		return target == from
	}
	under := prefix + "/"
	if head, _, splat := strings.Cut(target, ":splat"); splat {
		return strings.HasPrefix(head, under)
	}
	return target == prefix || strings.HasPrefix(target, under)
}

// encodedLen is the length of s once its non-ASCII bytes are percent-encoded.
func encodedLen(s string) int {
	n := len(s)
	for i := 0; i < len(s); i++ {
		if s[i] > unicode.MaxASCII {
			n += 2
		}
	}
	return n
}

func isAlnum(c rune) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}
