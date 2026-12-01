package metrics

import (
	"runtime"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// Collector implements prometheus.Collector and gathers system metrics on each
// scrape: agent metadata, uptime, Go runtime memory, and root filesystem usage.
type Collector struct {
	agentID  string
	hostname string
	os       string
	version  string
	start    time.Time

	agentInfo   prometheus.Gauge
	uptime      prometheus.Gauge
	memAlloc    prometheus.Gauge
	memSys      prometheus.Gauge
	diskTotal   *prometheus.GaugeVec
	diskFree    *prometheus.GaugeVec
	tenantCount prometheus.Gauge
}

// NewCollector creates a Collector that exposes phpanel_agent_* and phpanel_disk_*
// Prometheus metrics. The provided labels are attached to the phpanel_agent_info
// gauge as constant labels.
func NewCollector(agentID, hostname, osName, version string) *Collector {
	c := &Collector{
		agentID:  agentID,
		hostname: hostname,
		os:       osName,
		version:  version,
		start:    time.Now(),
		agentInfo: prometheus.NewGauge(prometheus.GaugeOpts{
			Name:        "phpanel_agent_info",
			Help:        "Agent metadata (always 1)",
			ConstLabels: prometheus.Labels{"agent_id": agentID, "hostname": hostname, "os": osName, "version": version},
		}),
		uptime: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "phpanel_agent_uptime_seconds",
			Help: "Seconds since agent started",
		}),
		memAlloc: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "phpanel_agent_memory_alloc_bytes",
			Help: "Go runtime allocated memory",
		}),
		memSys: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "phpanel_agent_memory_sys_bytes",
			Help: "Go runtime system memory",
		}),
		diskTotal: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "phpanel_disk_total_bytes",
			Help: "Disk total bytes",
		}, []string{"mountpoint"}),
		diskFree: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "phpanel_disk_free_bytes",
			Help: "Disk free bytes",
		}, []string{"mountpoint"}),
		tenantCount: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "phpanel_tenant_count",
			Help: "Number of active tenants",
		}),
	}
	c.agentInfo.Set(1)
	return c
}

// Describe sends the descriptors of all metrics to the provided channel.
func (c *Collector) Describe(ch chan<- *prometheus.Desc) {
	c.agentInfo.Describe(ch)
	c.uptime.Describe(ch)
	c.memAlloc.Describe(ch)
	c.memSys.Describe(ch)
	c.diskTotal.Describe(ch)
	c.diskFree.Describe(ch)
	c.tenantCount.Describe(ch)
}

// Collect gathers current metric values and sends them to the provided channel.
// It is called on each Prometheus scrape.
func (c *Collector) Collect(ch chan<- prometheus.Metric) {
	c.uptime.Set(time.Since(c.start).Seconds())

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	c.memAlloc.Set(float64(ms.Alloc))
	c.memSys.Set(float64(ms.Sys))

	var stat syscall.Statfs_t
	if err := syscall.Statfs("/", &stat); err == nil {
		c.diskTotal.WithLabelValues("/").Set(float64(stat.Blocks) * float64(stat.Bsize))
		c.diskFree.WithLabelValues("/").Set(float64(stat.Bfree) * float64(stat.Bsize))
	}

	c.agentInfo.Collect(ch)
	c.uptime.Collect(ch)
	c.memAlloc.Collect(ch)
	c.memSys.Collect(ch)
	c.diskTotal.Collect(ch)
	c.diskFree.Collect(ch)
	c.tenantCount.Collect(ch)
}
