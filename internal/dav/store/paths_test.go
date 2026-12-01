package store

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPathsForResolvesEverySubtree(t *testing.T) {
	p, err := PathsFor("/home/alice")
	require.NoError(t, err)
	assert.Equal(t, "/home/alice", p.TenantHome)
	assert.Equal(t, "/home/alice/.dav", p.DAVRoot)
	assert.Equal(t, "/home/alice/.dav/calendars", p.CalendarsDir)
	assert.Equal(t, "/home/alice/.dav/addressbooks", p.AddressbooksDir)
	assert.Equal(t, "/home/alice/.dav/.meta", p.MetaDir)
	assert.Equal(t, "/home/alice/.draft-blobs", p.DraftBlobsDir)
	assert.Equal(t, "/home/alice/.dav/recipient-history.ndjson", p.RecipientHistoryFile)
	assert.Equal(t, "/home/alice/.dav/.meta/draft-blob-refs.json", p.DraftBlobRefsFile)
}

func TestPathsForCleansTrailingSlash(t *testing.T) {
	p, err := PathsFor("/home/alice/")
	require.NoError(t, err)
	assert.Equal(t, "/home/alice", p.TenantHome)
}

func TestPathsForRejectsInvalidInputs(t *testing.T) {
	tests := []struct {
		name string
		home string
	}{
		{name: "empty", home: ""},
		{name: "whitespace", home: "  "},
		{name: "relative", home: "home/alice"},
		{name: "root", home: "/"},
		{name: "nul", home: "/home/alice\x00"},
		{name: "parent traversal", home: "/home/../etc"},
		{name: "trailing dot dot", home: "/home/.."},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := PathsFor(tc.home)
			require.Error(t, err)
		})
	}
}

func TestValidateSlug(t *testing.T) {
	good := []string{"contacts", "default", "shared-2026", "abc_def", "a", "team_marketing-2026", strings.Repeat("a", 63)}
	for _, s := range good {
		t.Run("good/"+s, func(t *testing.T) {
			assert.NoError(t, ValidateSlug(s))
		})
	}
	bad := []string{"", "Contacts", "with space", "with/slash", "..", "-leading-dash", "_leading-underscore", "trailing.dot.", "with..dots", strings.Repeat("a", 64), "this-is-a-very-long-slug-that-should-be-rejected-because-it-exceeds-the-cap-by-far"}
	for _, s := range bad {
		t.Run("bad/"+s, func(t *testing.T) {
			assert.Error(t, ValidateSlug(s))
		})
	}
}

func TestValidateUID(t *testing.T) {
	good := []string{"alice@example.org", "ical-1234", "a", "U-1", "user+tag@example.com", "urn:uuid:550e8400-e29b-41d4-a716-446655440000"}
	for _, s := range good {
		t.Run("good/"+s, func(t *testing.T) {
			assert.NoError(t, ValidateUID(s))
		})
	}
	bad := []string{
		"",
		"  ",
		".hidden",
		"trailing.",
		"has..dots",
		"with/slash",
		"with\\backslash",
		"with\x00null",
		"with space",
		"tilde~name",
		"shell$var",
		"semi;colon",
	}
	for _, s := range bad {
		t.Run("bad/"+s, func(t *testing.T) {
			assert.Error(t, ValidateUID(s))
		})
	}
	t.Run("too-long", func(t *testing.T) {
		long := make([]byte, 256)
		for i := range long {
			long[i] = 'a'
		}
		assert.Error(t, ValidateUID(string(long)))
	})
}

func TestValidateBlobHashAcceptsLowercaseHex(t *testing.T) {
	good := []string{
		strings.Repeat("0", 64),
		strings.Repeat("f", 64),
		strings.Repeat("a", 32) + strings.Repeat("9", 32),
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
	}
	for _, s := range good {
		t.Run(s, func(t *testing.T) {
			assert.NoError(t, ValidateBlobHash(s))
		})
	}
}

func TestValidateBlobHashRejectsInvalid(t *testing.T) {
	bad := map[string]string{
		"empty":      "",
		"too-short":  strings.Repeat("a", 63),
		"too-long":   strings.Repeat("a", 65),
		"uppercase":  strings.Repeat("A", 64),
		"non-hex":    strings.Repeat("g", 64),
		"with-space": strings.Repeat("a", 32) + " " + strings.Repeat("a", 31),
		"with-dash":  "e3b0c442-98fc-1c14-9afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"with-slash": "../" + strings.Repeat("a", 61),
		"nul":        strings.Repeat("a", 63) + "\x00",
	}
	for name, s := range bad {
		t.Run(name, func(t *testing.T) {
			err := ValidateBlobHash(s)
			require.Error(t, err)
			// The rejected hash must never appear in the error message
			// because the response body propagates this string back to
			// the client and the URL value is untrusted.
			if s != "" {
				assert.NotContains(t, err.Error(), s)
			}
		})
	}
}
