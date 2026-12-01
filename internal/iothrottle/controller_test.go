package iothrottle

import (
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFreezeDuration(t *testing.T) {
	const window = time.Second
	const maxFreeze = 200 * time.Millisecond
	const maxFrac = 0.8

	tests := []struct {
		name     string
		observed uint64
		budget   uint64
		want     time.Duration
	}{
		{"within budget", 5_000_000, 10_000_000, 0},
		{"exactly at budget", 10_000_000, 10_000_000, 0},
		{"unlimited budget (zero)", 999_000_000, 0, 0},
		{"zero observed", 0, 10_000_000, 0},
		// 2x over -> frac 0.5 -> 500ms, capped to maxFreeze 200ms.
		{"2x over capped by maxFreeze", 20_000_000, 10_000_000, maxFreeze},
		// far over -> frac approaches 1, clamped to maxFraction, then maxFreeze.
		{"far over capped", 1_000_000_000, 10_000_000, maxFreeze},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := freezeDuration(tc.observed, tc.budget, window, maxFrac, maxFreeze)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestFreezeDuration_FractionBelowCap(t *testing.T) {
	// 25% over budget -> frac = 1 - 1/1.25 = 0.2 -> 0.2 * 1s = 200ms, which
	// equals maxFreeze here, so raise maxFreeze to see the unclamped value.
	got := freezeDuration(12_500_000, 10_000_000, time.Second, 0.8, time.Second)
	assert.InDelta(t, float64(200*time.Millisecond), float64(got), float64(time.Millisecond))
}

func TestFreezeDuration_RespectsMaxFraction(t *testing.T) {
	// 10x over would want frac 0.9, but maxFraction 0.5 clamps it; maxFreeze
	// high enough not to interfere.
	got := freezeDuration(100_000_000, 10_000_000, time.Second, 0.5, time.Second)
	assert.Equal(t, 500*time.Millisecond, got)
}

func TestFreezeDuration_NonPositiveWindow(t *testing.T) {
	assert.Zero(t, freezeDuration(50_000_000, 10_000_000, 0, 0.8, time.Second))
}

func TestConfig_WithDefaults(t *testing.T) {
	c := Config{}.withDefaults()
	assert.Equal(t, defaultWindow, c.Window)
	assert.Equal(t, defaultMaxFreeze, c.MaxFreeze)
	assert.Equal(t, defaultMaxFraction, c.MaxFraction)
	require.NoError(t, c.Validate())
}

func TestConfig_Validate(t *testing.T) {
	bad := []Config{
		{MaxFraction: 1.5},             // fraction > 1
		{MaxFraction: -0.5},            // fraction < 0
		{MaxFraction: math.NaN()},      // fraction is not a number
		{Window: -time.Second},         // negative window
		{MaxFreeze: -time.Millisecond}, // negative freeze
		{Window: 100 * time.Millisecond, MaxFreeze: 200 * time.Millisecond, MaxFraction: 0.5}, // freeze > window
	}
	for i, c := range bad {
		assert.Error(t, c.Validate(), "case %d should fail", i)
	}
	good := []Config{
		{},              // all defaults
		{Enabled: true}, // operator sets only enabled -> defaults fill the rest
		{Window: time.Second, MaxFreeze: 200 * time.Millisecond, MaxFraction: 0.8},
	}
	for i, c := range good {
		assert.NoError(t, c.Validate(), "good case %d should pass", i)
	}
}
