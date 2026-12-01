package iothrottle

import (
	"fmt"
	"math"
	"time"
)

// Config controls the soft I/O throttle. It is disabled by default: the
// throttle is a lossy, best-effort control and must be opted into by the
// operator.
type Config struct {
	// Enabled turns the enforcer on. When false the meter may still run for
	// observability, but no tenant is ever frozen.
	Enabled bool
	// Window is the control interval. Each window the observed rate is
	// compared to the budget and at most one bounded freeze is applied.
	Window time.Duration
	// MaxFreeze caps a single freeze slice so a tenant is never frozen for
	// most of a window in one go.
	MaxFreeze time.Duration
	// MaxFraction caps the fraction of a window a tenant may be frozen, in
	// (0,1]. It bounds how hard the throttle can bite.
	MaxFraction float64
}

// Defaults mirror docs/design/w2-soft-io-throttle.md.
const (
	defaultWindow      = time.Second
	defaultMaxFreeze   = 200 * time.Millisecond
	defaultMaxFraction = 0.8
)

// withDefaults returns a copy with zero fields filled from the defaults.
func (c Config) withDefaults() Config {
	if c.Window <= 0 {
		c.Window = defaultWindow
	}
	if c.MaxFreeze <= 0 {
		c.MaxFreeze = defaultMaxFreeze
	}
	if c.MaxFraction <= 0 || math.IsNaN(c.MaxFraction) {
		c.MaxFraction = defaultMaxFraction
	}
	return c
}

// Validate reports operator configuration that would make the enforcer
// misbehave. A zero value on any field means "use the default", so an operator
// who sets only Enabled is valid; negative durations and an out-of-range
// fraction are rejected. The MaxFreeze-vs-Window check runs against the
// defaulted values the enforcer will actually use.
func (c Config) Validate() error {
	if math.IsNaN(c.MaxFraction) || c.MaxFraction < 0 || c.MaxFraction > 1 {
		return fmt.Errorf("iothrottle: max_fraction %v out of range [0,1] (0 = default)", c.MaxFraction)
	}
	if c.Window < 0 {
		return fmt.Errorf("iothrottle: window must not be negative, got %v", c.Window)
	}
	if c.MaxFreeze < 0 {
		return fmt.Errorf("iothrottle: max_freeze must not be negative, got %v", c.MaxFreeze)
	}
	d := c.withDefaults()
	if d.MaxFreeze > d.Window {
		return fmt.Errorf("iothrottle: max_freeze %v must not exceed window %v", d.MaxFreeze, d.Window)
	}
	return nil
}
