package platform

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
)

// The reserved list is reviewed by eye; sorted and unique keeps additions and
// omissions obvious in a diff.
func TestReservedAccountNameListIsSortedAndUnique(t *testing.T) {
	assert.True(t, slices.IsSorted(reservedAccountNameList), "keep reservedAccountNameList sorted")
	assert.Len(t, reservedAccountNames, len(reservedAccountNameList), "reservedAccountNameList has duplicates")
	for _, name := range reservedAccountNameList {
		assert.NoError(t, ValidateAccountName(name), "reserved name %q must itself be a valid account name", name)
	}
}
