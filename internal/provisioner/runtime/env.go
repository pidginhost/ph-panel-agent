package runtime

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Tenant runtime env limits. They bound the jail config the env is rendered
// into and the exec environment the jailed runtime starts with.
const (
	maxRuntimeEnvVars     = 64
	maxRuntimeEnvKeyLen   = 128
	maxRuntimeEnvValueLen = 4096
)

// runtimeEnvKeyRE is the portable environment variable name: no '=', no
// whitespace, no control bytes.
var runtimeEnvKeyRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// validateTenantEnv checks the env a tenant's runtime config carries. The
// panel sets it on the tenant's behalf, so it is untrusted: it only ever
// reaches the tenant's own jailed process, and never with a variable that
// makes the dynamic loader or glibc load a shared object. Errors name the key
// but never echo a value, which may be a secret.
func validateTenantEnv(env map[string]string) error {
	if len(env) > maxRuntimeEnvVars {
		return fmt.Errorf("runtime env: %d variables exceeds the limit of %d", len(env), maxRuntimeEnvVars)
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if err := validateEnvKey(k); err != nil {
			return fmt.Errorf("runtime env: %w", err)
		}
		if k == listenFDEnv || k == fpmSocketsEnv {
			return fmt.Errorf("runtime env: %s is set by the agent", k)
		}
		if isLoaderEnvKey(k) {
			return fmt.Errorf("runtime env: %s is not allowed: it makes the dynamic loader or glibc load a shared object", k)
		}
		if err := validateEnvValue(k, env[k]); err != nil {
			return fmt.Errorf("runtime env: %w", err)
		}
	}
	return nil
}

func validateEnvKey(key string) error {
	if len(key) > maxRuntimeEnvKeyLen || !runtimeEnvKeyRE.MatchString(key) {
		return fmt.Errorf("invalid variable name %q: must match [A-Za-z_][A-Za-z0-9_]* and be at most %d bytes", key, maxRuntimeEnvKeyLen)
	}
	return nil
}

func validateEnvValue(key, value string) error {
	if len(value) > maxRuntimeEnvValueLen {
		return fmt.Errorf("value of %s exceeds %d bytes", key, maxRuntimeEnvValueLen)
	}
	if strings.ContainsAny(value, "\x00\r\n") {
		return fmt.Errorf("value of %s contains a NUL or line break", key)
	}
	return nil
}

// isLoaderEnvKey reports the variables that make ld.so or glibc load code:
// the LD_* family (LD_PRELOAD, LD_LIBRARY_PATH, LD_AUDIT, ...) and
// GCONV_PATH, which points iconv at arbitrary modules. Matching ignores case
// so a near-miss spelling cannot slip through a later normalisation.
func isLoaderEnvKey(key string) bool {
	upper := strings.ToUpper(key)
	return strings.HasPrefix(upper, "LD_") || upper == "GCONV_PATH"
}

// jailEnvLines validates KEY=VALUE entries and returns them escaped for a
// protobuf text-format string, which is how nsjail reads its config. Only the
// backslash and double quote need escaping for printable ASCII; every other
// byte is written as an octal escape, so no value can end the string or the
// line it sits on.
func jailEnvLines(env []string) ([]string, error) {
	lines := make([]string, 0, len(env))
	for _, entry := range env {
		key, value, ok := strings.Cut(entry, "=")
		if !ok {
			return nil, fmt.Errorf("jail env: an entry has no '='")
		}
		if err := validateEnvKey(key); err != nil {
			return nil, fmt.Errorf("jail env: %w", err)
		}
		if strings.ContainsAny(value, "\x00\r\n") {
			return nil, fmt.Errorf("jail env: value of %s contains a NUL or line break", key)
		}
		lines = append(lines, escapeProtoText(entry))
	}
	return lines, nil
}

func escapeProtoText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\':
			b.WriteString(`\\`)
		case c == '"':
			b.WriteString(`\"`)
		case c >= 0x20 && c < 0x7f:
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, `\%03o`, c)
		}
	}
	return b.String()
}
