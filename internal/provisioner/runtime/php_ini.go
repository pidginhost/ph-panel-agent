package runtime

import (
	"fmt"
	"regexp"
	"strings"
)

// phpIniValueKind is the value syntax a tenant php.ini override accepts.
type phpIniValueKind int

const (
	phpIniSize phpIniValueKind = iota
	phpIniInteger
	phpIniBool
	phpIniTimezone
)

func (k phpIniValueKind) String() string {
	switch k {
	case phpIniSize:
		return "a byte count with an optional K, M, or G suffix"
	case phpIniInteger:
		return "an integer"
	case phpIniBool:
		return "one of on, off, true, false, 1, 0"
	case phpIniTimezone:
		return "a time zone name such as Europe/Bucharest"
	default:
		return "a supported value"
	}
}

// phpIniOverrides lists the php.ini directives a tenant may override and the
// syntax of each value. It mirrors the panel's phpIniWhitelist
// (core/internal/api/account/runtime.go); a directive added there must be
// added here before tenants can use it. Tenant overrides are written into the
// php-fpm pool file as php_admin_value lines, so everything else (pool
// directives, values that would break the pool's other sites such as
// doc_root, security settings such as open_basedir) must stay out of reach.
var phpIniOverrides = map[string]phpIniValueKind{
	"memory_limit":           phpIniSize,
	"post_max_size":          phpIniSize,
	"upload_max_filesize":    phpIniSize,
	"max_execution_time":     phpIniInteger,
	"max_input_time":         phpIniInteger,
	"max_file_uploads":       phpIniInteger,
	"max_input_vars":         phpIniInteger,
	"error_reporting":        phpIniInteger,
	"default_socket_timeout": phpIniInteger,
	"session.gc_maxlifetime": phpIniInteger,
	"display_errors":         phpIniBool,
	"date.timezone":          phpIniTimezone,
}

// maxPHPIniValueLen matches the panel's cap on free-form override values.
const maxPHPIniValueLen = 128

// The value patterns admit only characters php-fpm's ini parser takes
// literally. Newlines start a new directive, '[' opens a section, ';' starts a
// comment, quotes and '=' change tokenisation, "${...}" expands environment
// variables, and operators such as '&' or '~' build expressions from
// constants, so none of them can appear in any accepted value.
var (
	phpIniSizeValue     = regexp.MustCompile(`^[0-9]+[KMGkmg]?$`)
	phpIniIntegerValue  = regexp.MustCompile(`^[+-]?[0-9]+$`)
	phpIniTimezoneValue = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_+/-]*$`)
)

// validatePHPIniOverride rejects a tenant php.ini override the product does
// not support or whose value is not plain data of the directive's kind. The
// value is never echoed: a rejected value is tenant input that may carry an
// injection attempt.
func validatePHPIniOverride(key, value string) error {
	kind, ok := phpIniOverrides[key]
	if !ok {
		return fmt.Errorf("php.ini override %.64q is not supported", key)
	}
	if !phpIniValueValid(kind, value) {
		return fmt.Errorf("php.ini override %s: value must be %s", key, kind)
	}
	return nil
}

func phpIniValueValid(kind phpIniValueKind, value string) bool {
	if value == "" || len(value) > maxPHPIniValueLen {
		return false
	}
	switch kind {
	case phpIniSize:
		return phpIniSizeValue.MatchString(value)
	case phpIniInteger:
		return phpIniIntegerValue.MatchString(value)
	case phpIniBool:
		switch strings.ToLower(value) {
		case "on", "off", "true", "false", "1", "0":
			return true
		}
		return false
	case phpIniTimezone:
		return phpIniTimezoneValue.MatchString(value)
	default:
		return false
	}
}
