// Package apps — internal-package tests for readRedisReply malformed-input safety.
// These tests exercise the RESP parser directly (via bufio.Reader over strings.Reader)
// to catch the two confirmed defects:
//
//   - IMPORTANT-1: unbounded allocation on huge server-declared lengths
//   - IMPORTANT-2: integer-overflow panic on near-MaxInt declared lengths
//
// They live in package apps (not apps_test) so they can call the unexported
// readRedisReply and readRedisLine directly.
package apps

import (
	"bufio"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestReadRedisReply_MalformedInputs feeds readRedisReply various malformed RESP
// replies and asserts a returned error with NO panic.  The test must NOT allocate
// multi-GB slices — the safety caps prevent that.
func TestReadRedisReply_MalformedInputs(t *testing.T) {
	t.Parallel()

	type tc struct {
		name  string
		input string
	}
	cases := []tc{
		{
			name:  "huge bulk — 2 GB declared length",
			input: "$2000000000\r\n",
		},
		{
			name:  "overflow bulk — near MaxInt64",
			input: "$9223372036854775807\r\n",
		},
		{
			name:  "huge array — 100M elements",
			input: "*100000000\r\n",
		},
		{
			name:  "garbage bulk length",
			input: "$abc\r\n",
		},
		{
			name:  "short read — bulk declared 10 bytes but only 5 available",
			input: "$10\r\nshort",
		},
	}

	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			r := bufio.NewReader(strings.NewReader(c.input))
			// Must not panic; must return an error.
			_, err := readRedisReply(r)
			require.Error(t, err, "expected error for malformed input %q", c.input)
		})
	}
}

// TestReadRedisReply_NullRegressions confirms that null bulk ($-1) and null
// array (*-1) still parse cleanly without error after the safety fix.
func TestReadRedisReply_NullRegressions(t *testing.T) {
	t.Parallel()

	t.Run("null bulk $-1", func(t *testing.T) {
		t.Parallel()
		r := bufio.NewReader(strings.NewReader("$-1\r\n"))
		reply, err := readRedisReply(r)
		require.NoError(t, err)
		require.True(t, reply.IsNil, "expected IsNil for $-1")
		require.Equal(t, byte('$'), reply.Kind)
	})

	t.Run("null array *-1", func(t *testing.T) {
		t.Parallel()
		r := bufio.NewReader(strings.NewReader("*-1\r\n"))
		reply, err := readRedisReply(r)
		require.NoError(t, err)
		require.True(t, reply.IsNil, "expected IsNil for *-1")
		require.Equal(t, byte('*'), reply.Kind)
	})
}

// TestReadRedisLine_HugeBulk confirms the pre-existing readRedisLine shares the
// same safety fix and rejects a huge declared bulk length.
func TestReadRedisLine_HugeBulk(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		input string
	}{
		{"huge bulk 2 GB", "$2000000000\r\n"},
		{"overflow bulk MaxInt64", "$9223372036854775807\r\n"},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			r := bufio.NewReader(strings.NewReader(c.input))
			_, err := readRedisLine(r)
			require.Error(t, err, "expected error for %q", c.input)
		})
	}
}
