//go:build !linux

package sitefs

import "os"

func tryCloneRange(_, _ *os.File, _ int64) bool { return false }
