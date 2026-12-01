package mail

// wroteErr drops the "did it write" flag from a managed writer so the
// tests that only care about the resulting file keep reading as one
// assertion. The flag itself is covered by convergence_test.go.
func wroteErr(_ bool, err error) error { return err }
