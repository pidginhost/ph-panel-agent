package quota

import (
	"context"
	"fmt"
	"math"
	"strings"
)

// SpareBytes returns how many bytes the tenant may still write before the
// hard block limit, and false when it has none. The number is old as soon as
// it is read, and says nothing about the limit on the number of files.
func (q *VFSQuota) SpareBytes(ctx context.Context, username string) (spare uint64, limited bool, err error) {
	fs := q.resolveQuotaFilesystem()
	res, err := q.runRepquotaCSV(ctx, fs)
	if err != nil {
		return 0, false, fmt.Errorf("repquota: %w", err)
	}
	if res.ExitCode != 0 {
		return 0, false, fmt.Errorf("repquota exit %d: %s", res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	values, ok := quotaCSVRow(res.Stdout, username, "BlockUsed", "BlockHardLimit")
	if !ok {
		return 0, false, fmt.Errorf("repquota reports no usable quota of %s on %s", username, fs)
	}
	usedKB, hardKB := values[0], values[1]
	if hardKB == 0 {
		return 0, false, nil
	}
	spareKB := hardKB - min(usedKB, hardKB)
	if spareKB > math.MaxUint64/1024 {
		return 0, false, fmt.Errorf("the spare quota of %s overflows bytes", username)
	}
	return spareKB * 1024, true, nil
}
