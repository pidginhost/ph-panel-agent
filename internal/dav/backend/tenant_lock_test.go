package backend

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/dav/store"
)

// Two mailboxes of one tenant write the same collection: every write must get
// its own sequence number, and the file must hold the last one.
func TestConcurrentWritersOfOneTenantKeepSequence(t *testing.T) {
	home := t.TempDir()
	alice := testIdentity(t, home)
	bob := alice
	bob.Username = "bob@example.org"
	sink := &collectingSink{}
	b := New(WithEventSink(sink))
	const writes = 20
	var wg sync.WaitGroup
	for _, id := range []string{alice.Username, bob.Username} {
		identity := alice
		identity.Username = id
		for i := range writes {
			wg.Go(func() {
				url := fmt.Sprintf("%s/%s/default/e%d.ics", CalendarPrefix, id, i%5)
				_, err := b.PutCalendarObject(ContextWithAuth(t.Context(), identity), url, testCalendar("e", id, time.Now(), time.Now().Add(time.Hour)), nil)
				assert.NoError(t, err)
			})
		}
	}
	wg.Wait()
	seen := map[string]map[uint64]bool{}
	for _, event := range sink.events {
		if seen[event.Username] == nil {
			seen[event.Username] = map[uint64]bool{}
		}
		seen[event.Username][event.Seq] = true
	}
	assert.Len(t, seen[alice.Username], writes)
	assert.Len(t, seen[bob.Username], writes)
	raw, err := os.ReadFile(filepath.Join(home, ".dav/.meta/seq.json"))
	require.NoError(t, err)
	var stored map[string]uint64
	require.NoError(t, json.Unmarshal(raw, &stored))
	for _, id := range []string{alice.Username, bob.Username} {
		assert.Equal(t, uint64(writes), stored[id+":"+store.SeqKindCalendar])
	}
}

type collectingSink struct {
	mu     sync.Mutex
	events []Event
}

func (s *collectingSink) EmitDAVEvent(_ context.Context, event Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, event)
}
