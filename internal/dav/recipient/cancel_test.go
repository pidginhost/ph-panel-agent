package recipient

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHistoryMutationCancelsBehindRecorder(t *testing.T) {
	for _, operation := range []string{"record", "import"} {
		t.Run(operation, func(t *testing.T) {
			sink := &stubSink{}
			rec, paths, _ := newRecorder(t, sink, time.Now)
			before, err := os.ReadFile(paths.RecipientHistoryFile)
			require.NoError(t, err)
			// Another request holds the recorder mutex while waiting on a
			// tenant-controlled file lock. This request has its own deadline.
			rec.mu.Lock()
			done := make(chan error, 1)
			pending := true
			t.Cleanup(func() {
				rec.mu.Unlock()
				if pending {
					_ = <-done
				}
			})
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			go func() {
				var err error
				if operation == "record" {
					_, err = rec.Record(ctx, Submission{Mailbox: "alice@example.com", To: []Address{{Email: "bob@example.com"}}})
				} else {
					_, _, err = rec.Import(ctx, "alice@example.com", []ImportEntry{{EmailLower: "bob@example.com", HitCount: 1, LastSeenAt: time.Now().UTC()}})
				}
				done <- err
			}()
			select {
			case err := <-done:
				pending = false
				require.ErrorIs(t, err, context.DeadlineExceeded)
			case <-time.After(5 * time.Second):
				t.Fatal("queued history mutation ignored its deadline")
			}
			after, err := os.ReadFile(paths.RecipientHistoryFile)
			require.NoError(t, err)
			assert.Equal(t, before, after)
			assert.Empty(t, sink.snapshot())
		})
	}
}
