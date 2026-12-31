// Package dnstemplate holds the Knot template settings shared by host
// bootstrap, which puts them on template[default], and the Knot provisioner,
// which copies them into every agent-owned template. Knot templates do not
// inherit from each other, so a template without them would move zone files
// or turn semantic checks back on.
package dnstemplate

// RateLimitModule is the query module host bootstrap makes global on a static
// node. global-module exists on the default template alone and applies to
// every zone, so templates neither copy it nor lose anything by that.
const RateLimitModule = "mod-rrl/static"

// Setting is one template item and the value bootstrap sets when
// template[default] lacks it.
type Setting struct {
	Item  string
	Value string
}

// Common lists the template items every zone template carries. The storage
// and file values match the distribution packages; semantic checks stay off
// because the agent seeds an apex NS that points at the apex itself.
var Common = []Setting{
	{Item: "storage", Value: "/var/lib/knot"},
	{Item: "file", Value: "%s.zone"},
	{Item: "journal-content", Value: "changes"},
	{Item: "semantic-checks", Value: "off"},
}
