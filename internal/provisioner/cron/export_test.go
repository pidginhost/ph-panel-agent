package cron

// ShellSingleQuote exposes the unexported shellSingleQuote helper to the
// external (cron_test) test package so the command round-trip through the outer
// shell can be exercised directly. Test-only; not part of the public API.
var ShellSingleQuote = shellSingleQuote
