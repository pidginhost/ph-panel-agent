package logs

import (
	"bufio"
	"errors"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// DefaultTopLimit caps top-paths / top-referrers when the caller does
// not specify one.
const DefaultTopLimit = 10

// maxAccessLogLineBytes bounds memory used for a single hostile log
// line. Oversized lines are skipped and parsing resumes at the next
// newline.
const maxAccessLogLineBytes = 1024 * 1024

// StatCount is one key with an occurrence count.
type StatCount struct {
	Key   string
	Count uint64
}

// DayBandwidth aggregates a single calendar day (UTC of the log's own
// timezone offset is preserved as written).
type DayBandwidth struct {
	Day      string // YYYY-MM-DD
	Requests uint64
	Bytes    uint64
}

// AccessStats is the parsed aggregate of an nginx combined-format access
// log.
type AccessStats struct {
	TotalRequests  uint64
	UniqueVisitors uint64
	TotalBytes     uint64
	ParsedLines    uint64
	SkippedLines   uint64
	TopPaths       []StatCount
	TopReferrers   []StatCount
	StatusClasses  []StatCount
	PerDay         []DayBandwidth
}

// combinedLogRE matches the nginx/apache "combined" log format:
//
//	$remote_addr - $remote_user [$time_local] "$request" $status
//	$body_bytes_sent "$http_referer" "$http_user_agent"
var combinedLogRE = regexp.MustCompile(
	`^(\S+) \S+ \S+ \[([^\]]+)\] "([^"]*)" (\d{3}) (\d+|-) "([^"]*)" "([^"]*)"`,
)

// accessLogTimeLayout is nginx's default $time_local format.
const accessLogTimeLayout = "02/Jan/2006:15:04:05 -0700"

// ParseAccessLog reads combined-format log lines from r and returns the
// aggregate statistics. Malformed lines are counted in SkippedLines and
// otherwise ignored. topLimit (<=0 -> DefaultTopLimit) caps the top
// paths/referrers lists.
func ParseAccessLog(r io.Reader, topLimit int) AccessStats {
	if topLimit <= 0 {
		topLimit = DefaultTopLimit
	}
	var st AccessStats
	visitors := make(map[string]struct{})
	paths := make(map[string]uint64)
	referrers := make(map[string]uint64)
	statusClasses := make(map[string]uint64)
	perDay := make(map[string]*DayBandwidth)

	reader := bufio.NewReaderSize(r, 64*1024)
	for {
		line, skipped, err := readAccessLogLine(reader)
		if skipped {
			st.SkippedLines++
		}
		if err != nil {
			if !errors.Is(err, io.EOF) && !skipped {
				st.SkippedLines++
			}
			break
		}
		if skipped {
			continue
		}
		if strings.TrimSpace(line) == "" {
			continue
		}
		m := combinedLogRE.FindStringSubmatch(line)
		if m == nil {
			st.SkippedLines++
			continue
		}
		ip, ts, request, status, bytesField, referer := m[1], m[2], m[3], m[4], m[5], m[6]

		st.ParsedLines++
		st.TotalRequests++
		visitors[ip] = struct{}{}

		var bytes uint64
		if bytesField != "-" {
			if b, err := strconv.ParseUint(bytesField, 10, 64); err == nil {
				bytes = b
				st.TotalBytes += b
			}
		}

		if path := requestPath(request); path != "" {
			paths[path]++
		}
		if referer != "" && referer != "-" {
			referrers[referer]++
		}
		statusClasses[statusClass(status)]++

		if day := logDay(ts); day != "" {
			d := perDay[day]
			if d == nil {
				d = &DayBandwidth{Day: day}
				perDay[day] = d
			}
			d.Requests++
			d.Bytes += bytes
		}
	}

	st.UniqueVisitors = uint64(len(visitors))
	st.TopPaths = topN(paths, topLimit)
	st.TopReferrers = topN(referrers, topLimit)
	st.StatusClasses = sortedByKey(statusClasses)
	st.PerDay = sortedDays(perDay)
	return st
}

func readAccessLogLine(r *bufio.Reader) (string, bool, error) {
	var buf []byte
	oversized := false
	for {
		fragment, err := r.ReadSlice('\n')
		if len(fragment) > 0 && !oversized {
			if len(buf)+len(fragment) > maxAccessLogLineBytes {
				oversized = true
				buf = nil
			} else {
				buf = append(buf, fragment...)
			}
		}
		switch {
		case err == nil:
			if oversized {
				return "", true, nil
			}
			return trimAccessLogLine(buf), false, nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF):
			if len(fragment) == 0 && len(buf) == 0 && !oversized {
				return "", false, io.EOF
			}
			if oversized {
				return "", true, nil
			}
			return trimAccessLogLine(buf), false, nil
		default:
			return "", oversized, err
		}
	}
}

func trimAccessLogLine(line []byte) string {
	return strings.TrimRight(string(line), "\r\n")
}

// requestPath extracts the URL path from a request line ("GET /a?b=1
// HTTP/1.1"), dropping the query string so distinct query strings group
// under one path.
func requestPath(request string) string {
	fields := strings.Fields(request)
	if len(fields) < 2 {
		return ""
	}
	p := fields[1]
	if i := strings.IndexByte(p, '?'); i >= 0 {
		p = p[:i]
	}
	return p
}

func statusClass(status string) string {
	if len(status) == 0 {
		return "other"
	}
	switch status[0] {
	case '2':
		return "2xx"
	case '3':
		return "3xx"
	case '4':
		return "4xx"
	case '5':
		return "5xx"
	default:
		return "other"
	}
}

func logDay(ts string) string {
	t, err := time.Parse(accessLogTimeLayout, ts)
	if err != nil {
		return ""
	}
	return t.Format("2006-01-02")
}

// topN returns the highest-count entries, descending by count then
// ascending by key for a stable order.
func topN(m map[string]uint64, limit int) []StatCount {
	out := make([]StatCount, 0, len(m))
	for k, v := range m {
		out = append(out, StatCount{Key: k, Count: v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Key < out[j].Key
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func sortedByKey(m map[string]uint64) []StatCount {
	out := make([]StatCount, 0, len(m))
	for k, v := range m {
		out = append(out, StatCount{Key: k, Count: v})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

func sortedDays(m map[string]*DayBandwidth) []DayBandwidth {
	out := make([]DayBandwidth, 0, len(m))
	for _, v := range m {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Day < out[j].Day })
	return out
}
