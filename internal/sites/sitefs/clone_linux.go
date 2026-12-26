package sitefs

import (
	"os"

	"golang.org/x/sys/unix"
)

// A bounded reflink produces a different inode. Never hard-link mutable
// tenant files, even if they are currently read-only. The one exception is
// an account with revisions: a new version is linked to unchanged files of the
// live one (linkOrCopy), and the settling after the switch ends the sharing.
func tryCloneRange(dst, src *os.File, n int64) bool {
	if n <= 0 {
		return false
	}
	request := unix.FileCloneRange{
		Src_fd:     int64(src.Fd()), // #nosec G115 -- open descriptors fit in a signed int
		Src_length: uint64(n),       // #nosec G115 -- positive, bounded by MaxExtractedBytes
	}
	return unix.IoctlFileCloneRange(int(dst.Fd()), &request) == nil // #nosec G115 -- open descriptor
}
