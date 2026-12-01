package backupcfg

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheckStageSpaceKeepsTheReserve(t *testing.T) {
	free := func(n uint64) func(string) (uint64, error) {
		return func(string) (uint64, error) { return n, nil }
	}
	require.NoError(t, CheckStageSpace("/stage", 0, free(StageHeadroomBytes)))
	require.NoError(t, CheckStageSpace("/stage", 5, free(StageHeadroomBytes+5)))
	require.Error(t, CheckStageSpace("/stage", 6, free(StageHeadroomBytes+5)))
	require.Error(t, CheckStageSpace("/stage", 0, free(StageHeadroomBytes-1)))
	require.Error(t, CheckStageSpace("/stage", 1, func(string) (uint64, error) { return 0, errors.New("statfs failed") }))
}

func TestFreeBytesMeasuresARealDirectory(t *testing.T) {
	n, err := FreeBytes(t.TempDir())
	require.NoError(t, err)
	assert.Positive(t, n)
	_, err = FreeBytes("/nonexistent-phpanel-stage")
	require.Error(t, err)
}
