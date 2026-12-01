package observability

import (
	"runtime"
	"syscall"
	"time"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
)

// Collector gathers system metrics.
type Collector struct {
	agentID   string
	hostname  string
	os        string
	startTime time.Time
}

func NewCollector(agentID, hostname, osName string) *Collector {
	return &Collector{
		agentID:   agentID,
		hostname:  hostname,
		os:        osName,
		startTime: time.Now(),
	}
}

// Collect returns the current server status.
func (c *Collector) Collect() *agentv1.ServerStatusResponse {
	var memStats runtime.MemStats
	runtime.ReadMemStats(&memStats)

	status := &agentv1.ServerStatusResponse{
		AgentId:       c.agentID,
		Hostname:      c.hostname,
		Os:            c.os,
		UptimeSeconds: uint64(time.Since(c.startTime).Seconds()),
		Resources: &agentv1.ResourceUsage{
			MemoryUsedBytes:  memStats.Alloc,
			MemoryTotalBytes: memStats.Sys,
		},
	}

	// Try to get disk usage
	var stat syscall.Statfs_t
	if err := syscall.Statfs("/", &stat); err == nil {
		// #nosec G115 -- statfs Bsize is a positive int64 in practice (filesystem block size); uint64 conversion is the canonical pattern
		status.Resources.DiskTotalBytes = stat.Blocks * uint64(stat.Bsize)
		// #nosec G115 -- see note above
		status.Resources.DiskUsedBytes = (stat.Blocks - stat.Bfree) * uint64(stat.Bsize)
	}

	return status
}
