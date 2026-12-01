package acme

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/idna"
)

func TestIDNARejectsASCIIOnlyPunycodeLabels(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		decode func(string) (string, error)
	}{
		{
			name:   "ascii conversion",
			decode: idna.ToASCII,
		},
		{
			name:   "unicode conversion",
			decode: idna.ToUnicode,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			_, err := tt.decode("xn--example-.com")

			require.Error(t, err)
		})
	}
}

func TestValidateIssueDomainsRejectsASCIIOnlyPunycodeLabels(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		domains []string
		wantErr string
	}{
		{
			name:    "empty certificate names",
			domains: nil,
			wantErr: "at least one certificate domain is required",
		},
		{
			name:    "single ascii only ace label",
			domains: []string{"xn--books-"},
			wantErr: "ascii-only punycode label",
		},
		{
			name:    "embedded ascii only ace label",
			domains: []string{"www.xn--books-.example.com"},
			wantErr: "ascii-only punycode label",
		},
		{
			name:    "uppercase ascii only ace label",
			domains: []string{"WWW.XN--BOOKS-.EXAMPLE.COM"},
			wantErr: "ascii-only punycode label",
		},
		{
			name:    "idna separator ascii only ace label",
			domains: []string{"www\u3002xn--books-\u3002example.com"},
			wantErr: "ascii-only punycode label",
		},
		{
			name:    "valid unicode ace label still accepted",
			domains: []string{"xn--bcher-kva.example.com"},
		},
		{
			name:    "plain ascii domain still accepted",
			domains: []string{"books.example.com"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateIssueDomains(tt.domains)
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
				return
			}

			require.NoError(t, err)
		})
	}
}

func TestClientIssueRejectsInvalidDomainBeforeAccountAccess(t *testing.T) {
	t.Parallel()

	client := &Client{}
	cert, key, err := client.Issue(context.Background(), []string{"xn--books-"}, "http-01", nil)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "validate certificate domains")
	assert.Contains(t, err.Error(), "ascii-only punycode label")
	assert.Nil(t, cert)
	assert.Nil(t, key)
}
