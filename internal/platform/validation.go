package platform

import "errors"

// ErrServiceConfigRejected distinguishes a completed check from a command
// that could not run, so callers do not revert config on execution failures.
var ErrServiceConfigRejected = errors.New("config validation failed")
