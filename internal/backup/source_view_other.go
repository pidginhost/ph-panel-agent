//go:build !linux

package backup

import (
	"errors"
	"os"
)

var errNoSourceView = errors.New("backup source view: needs Linux mount namespaces")

// sourceViewExecutable refuses a root agent, which would read tenant homes
// through tenant-controlled symlinks; a developer agent reads them directly.
func sourceViewExecutable() (string, error) {
	if os.Geteuid() == 0 {
		return "", errNoSourceView
	}
	return "", nil
}

// RunSourceView is unavailable off Linux.
func RunSourceView([]string) error {
	return errNoSourceView
}
