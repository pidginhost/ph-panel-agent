package backup

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseSourceViewArgs(t *testing.T) {
	home, args, err := parseSourceViewArgs([]string{"/home/alice", "--", "backup", "--json", "/home/alice"})
	require.NoError(t, err)
	assert.Equal(t, "/home/alice", home)
	assert.Equal(t, []string{"backup", "--json", "/home/alice"}, args)

	for name, args := range map[string][]string{
		"empty":           nil,
		"no separator":    {"/home/alice", "backup"},
		"no restic args":  {"/home/alice", "--"},
		"relative home":   {"home/alice", "--", "backup"},
		"base dir":        {"/home", "--", "backup"},
		"outside home":    {"/etc", "--", "backup"},
		"unclean home":    {"/home/alice/", "--", "backup"},
		"dot-dot home":    {"/home/alice/../bob", "--", "backup"},
		"nested home":     {"/home/alice/subdir", "--", "backup"},
		"invalid account": {"/home/not an account", "--", "backup"},
		"system account":  {"/home/root", "--", "backup"},
		"not a backup":    {"/home/alice", "--", "restore", "latest"},
		"second home arg": {"/home/alice", "/home/bob", "--", "backup"},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := parseSourceViewArgs(args)
			assert.Error(t, err)
		})
	}
}
