package main

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

func TestACMEDomainClassifier(t *testing.T) {
	hosted := func(string) bool { return true }
	notHosted := func(string) bool { return false }
	domain := provisioner.DomainInfo{Name: "site.example.com"}
	for _, tc := range []struct {
		name       string
		challenge  string
		knot       bool
		cloudflare bool
		zoneExists func(string) bool
		wantType   string
		wantDNS    string
	}{
		// A zone the node hosts locally is not proof of public delegation.
		{name: "default with a local zone", challenge: "http-01", knot: true, zoneExists: hosted, wantType: "http-01"},
		{name: "unset with a local zone", knot: true, zoneExists: hosted, wantType: "http-01"},
		{name: "dns-01 opt-in with a local zone", challenge: "dns-01", knot: true, zoneExists: hosted, wantType: "dns-01", wantDNS: "knot"},
		{name: "dns-01 opt-in is case-insensitive", challenge: " DNS-01 ", knot: true, zoneExists: hosted, wantType: "dns-01", wantDNS: "knot"},
		{name: "dns-01 opt-in without the zone", challenge: "dns-01", knot: true, zoneExists: notHosted, wantType: "http-01"},
		{name: "dns-01 opt-in without knot", challenge: "dns-01", zoneExists: hosted, wantType: "http-01"},
		{name: "cloudflare token", challenge: "http-01", cloudflare: true, zoneExists: notHosted, wantType: "dns-01", wantDNS: "cloudflare"},
		{name: "knot opt-in wins over cloudflare for local zones", challenge: "dns-01", knot: true, cloudflare: true, zoneExists: hosted, wantType: "dns-01", wantDNS: "knot"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ct, dp := acmeDomainClassifier(tc.challenge, tc.knot, tc.cloudflare, tc.zoneExists)(domain)
			assert.Equal(t, tc.wantType, ct)
			assert.Equal(t, tc.wantDNS, dp)
		})
	}
}
