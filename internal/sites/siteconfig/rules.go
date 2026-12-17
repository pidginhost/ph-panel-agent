package siteconfig

import (
	"fmt"
	"slices"
	"sort"
	"strings"
)

// The checks below are shared by pidgin.toml and the rules a panel keeps for
// a domain, so both accept and refuse the same input.

const tooManyHeadersMessage = "a header rule may set at most 20 headers; split it into more rules."

// CheckRulePath returns why a path of a rule is refused, or "". key names the
// setting in the message. A path is exact, or ends in /* for a folder and
// everything under it.
func CheckRulePath(key, v string) string { return checkRulePath(key, v) }

// CheckRedirect checks a redirect given outside a settings file, such as a
// domain's redirect in the panel. It returns the rule with to
// percent-encoded, or why it is refused. A zero status means 301.
func CheckRedirect(from, to string, status int) (Redirect, string) {
	if msg := checkRulePath("from", from); msg != "" {
		return Redirect{}, msg
	}
	encoded, msg := checkRedirectTo(from, to)
	if msg != "" {
		return Redirect{}, msg
	}
	switch status {
	case 0:
		status = 301
	case 301, 302, 307, 308:
	default:
		return Redirect{}, statusMessage
	}
	return Redirect{From: from, To: encoded, Status: status}, ""
}

// CheckHeaderRule checks a header rule given outside a settings file. It
// returns the rule with its headers sorted by name, or why it is refused.
func CheckHeaderRule(path string, values []Header) (HeaderRule, string) {
	if msg := checkRulePath("for", path); msg != "" {
		return HeaderRule{}, msg
	}
	if len(values) == 0 {
		return HeaderRule{}, "this header rule has no headers; add at least one."
	}
	if len(values) > maxHeadersPerRule {
		return HeaderRule{}, tooManyHeadersMessage
	}
	seen := map[string]bool{}
	for _, h := range values {
		if msg := checkHeader(h.Name, h.Value, seen); msg != "" {
			return HeaderRule{}, msg
		}
		seen[strings.ToLower(h.Name)] = true
	}
	out := slices.Clone(values)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return HeaderRule{For: path, Values: out}, ""
}

// checkRedirectTo checks where a redirect from from leads and returns it
// percent-encoded, or why it is refused.
func checkRedirectTo(from, to string) (string, string) {
	encoded, msg := encodeTo(to)
	if msg != "" {
		return "", msg
	}
	if strings.Contains(encoded, ":splat") && !strings.HasSuffix(from, "*") {
		return "", "to uses :splat, but from has no * to fill it; end from with /* or remove :splat."
	}
	if leadsBack(from, encoded) {
		return "", "this redirect leads back to an address its own from matches, which would loop; send it somewhere else."
	}
	return encoded, ""
}

// checkHeader returns why one header of a rule is refused, or "". seen holds
// the lower-case names already in the rule.
func checkHeader(name, value string, seen map[string]bool) string {
	lower := strings.ToLower(name)
	switch {
	case !headerName(name):
		return fmt.Sprintf("header name %s may contain only letters, digits and -.", quote(name))
	case slices.ContainsFunc(refusedHeaders, func(r string) bool { return strings.EqualFold(r, name) }):
		return fmt.Sprintf("%s is a header the server sets itself, so it cannot be set here.", quote(name))
	case seen[lower]:
		return fmt.Sprintf("header %s appears twice in this rule, in another case; keep one.", quote(name))
	case !printableASCII(value):
		return fmt.Sprintf("the value of header %s must be printable ASCII, without line breaks, tabs or accented letters.", quote(name))
	case len(value) > maxValueLen:
		return fmt.Sprintf("the value of header %s is longer than 2,000 characters.", quote(name))
	}
	return ""
}
