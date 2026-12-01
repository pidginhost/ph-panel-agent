package logs

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const sampleAccessLog = `203.0.113.1 - - [10/Oct/2024:13:55:36 -0700] "GET /index.html HTTP/1.1" 200 1024 "https://ref.example/" "Mozilla/5.0"
203.0.113.1 - - [10/Oct/2024:13:55:40 -0700] "GET /about?utm=x HTTP/1.1" 200 512 "https://ref.example/" "Mozilla/5.0"
198.51.100.7 - - [10/Oct/2024:14:01:00 -0700] "GET /index.html HTTP/1.1" 200 1024 "-" "curl/8"
198.51.100.7 - - [11/Oct/2024:09:00:00 -0700] "POST /login HTTP/1.1" 404 200 "https://other.example/" "Mozilla/5.0"
198.51.100.7 - - [11/Oct/2024:09:00:05 -0700] "GET /boom HTTP/1.1" 500 0 "-" "Mozilla/5.0"
this is not a valid log line
`

func TestParseAccessLog(t *testing.T) {
	st := ParseAccessLog(strings.NewReader(sampleAccessLog), 10)

	assert.Equal(t, uint64(5), st.TotalRequests)
	assert.Equal(t, uint64(2), st.UniqueVisitors, "two distinct IPs")
	assert.Equal(t, uint64(1024+512+1024+200+0), st.TotalBytes)
	assert.Equal(t, uint64(5), st.ParsedLines)
	assert.Equal(t, uint64(1), st.SkippedLines, "the bogus trailing line")

	// /index.html appears twice -> top path; query string dropped so
	// /about groups under "/about".
	require.NotEmpty(t, st.TopPaths)
	assert.Equal(t, "/index.html", st.TopPaths[0].Key)
	assert.Equal(t, uint64(2), st.TopPaths[0].Count)
	paths := map[string]uint64{}
	for _, p := range st.TopPaths {
		paths[p.Key] = p.Count
	}
	assert.Equal(t, uint64(1), paths["/about"])

	// status classes
	classes := map[string]uint64{}
	for _, c := range st.StatusClasses {
		classes[c.Key] = c.Count
	}
	assert.Equal(t, uint64(3), classes["2xx"])
	assert.Equal(t, uint64(1), classes["4xx"])
	assert.Equal(t, uint64(1), classes["5xx"])

	// referrers exclude "-"
	refs := map[string]uint64{}
	for _, r := range st.TopReferrers {
		refs[r.Key] = r.Count
	}
	assert.Equal(t, uint64(2), refs["https://ref.example/"])
	_, hasDash := refs["-"]
	assert.False(t, hasDash, "'-' referer must be excluded")

	// per-day, ascending
	require.Len(t, st.PerDay, 2)
	assert.Equal(t, "2024-10-10", st.PerDay[0].Day)
	assert.Equal(t, uint64(3), st.PerDay[0].Requests)
	assert.Equal(t, "2024-10-11", st.PerDay[1].Day)
	assert.Equal(t, uint64(2), st.PerDay[1].Requests)
}

func TestParseAccessLogEmpty(t *testing.T) {
	st := ParseAccessLog(strings.NewReader(""), 0)
	assert.Equal(t, uint64(0), st.TotalRequests)
	assert.Equal(t, uint64(0), st.UniqueVisitors)
	assert.Empty(t, st.TopPaths)
	assert.Empty(t, st.PerDay)
}

func TestParseAccessLogTopLimit(t *testing.T) {
	var b strings.Builder
	// 15 distinct paths, each once.
	for i := 0; i < 15; i++ {
		b.WriteString(`10.0.0.1 - - [10/Oct/2024:13:55:36 -0700] "GET /p`)
		b.WriteByte(byte('a' + i))
		b.WriteString(` HTTP/1.1" 200 10 "-" "ua"` + "\n")
	}
	st := ParseAccessLog(strings.NewReader(b.String()), 5)
	assert.Len(t, st.TopPaths, 5, "top limit honored")
}

func TestParseAccessLogSkipsOversizedLineAndContinues(t *testing.T) {
	validLine := `203.0.113.9 - - [10/Oct/2024:13:55:36 -0700] "GET /after-large HTTP/1.1" 200 42 "-" "ua"` + "\n"
	input := strings.Repeat("x", maxAccessLogLineBytes+1) + "\n" + validLine

	st := ParseAccessLog(strings.NewReader(input), 10)

	assert.Equal(t, uint64(1), st.SkippedLines)
	assert.Equal(t, uint64(1), st.ParsedLines)
	assert.Equal(t, uint64(1), st.TotalRequests)
	require.Len(t, st.TopPaths, 1)
	assert.Equal(t, "/after-large", st.TopPaths[0].Key)
}
