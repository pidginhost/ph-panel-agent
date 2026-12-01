package draftimap

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A request queued behind a live save must honor its own deadline, even
// while the first request continues to hold the draft and index mutexes.
func TestDraftMutationCancelsBehindSave(t *testing.T) {
	for _, operation := range []string{"save", "delete"} {
		for _, draftID := range []string{"held", "other"} {
			t.Run(operation+"/"+draftID, func(t *testing.T) {
				imap := newFakeIMAP()
				gate := newAppendGate()
				imap.appendGate = gate
				sink := &stubSink{}
				w, paths := newTestWrapper(t, imap, sink, time.Now)
				body := []byte("From: alice@example.com\r\n" + HeaderDraftID + ": held\r\n\r\nbody\r\n")
				held := make(chan error, 1)
				done := make(chan error, 1)
				pending := false
				go func() {
					_, err := w.Save(context.Background(), "alice@example.com", SaveInput{DraftID: "held", MIMEBody: body})
					held <- err
				}()
				t.Cleanup(func() {
					close(gate.release)
					assert.NoError(t, <-held)
					if pending {
						_ = <-done
					}
				})
				select {
				case <-gate.entered:
				case <-time.After(5 * time.Second):
					t.Fatal("first save did not reach APPEND")
				}

				ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
				defer cancel()
				queuedBody := []byte("From: alice@example.com\r\n" + HeaderDraftID + ": " + draftID + "\r\n\r\nbody\r\n")
				pending = true
				go func() {
					var err error
					if operation == "save" {
						_, err = w.Save(ctx, "alice@example.com", SaveInput{DraftID: draftID, MIMEBody: queuedBody})
					} else {
						err = w.Delete(ctx, "alice@example.com", draftID)
					}
					done <- err
				}()
				select {
				case err := <-done:
					pending = false
					require.ErrorIs(t, err, context.DeadlineExceeded)
				case <-time.After(5 * time.Second):
					t.Fatal("queued mutation ignored its deadline")
				}
				assert.EqualValues(t, 1, imap.appendCount())
				assert.Zero(t, imap.expungeCount())
				idx, err := loadRefsForTest(paths.DraftBlobRefsFile)
				require.NoError(t, err)
				assert.Empty(t, idx)
				changed, deleted := sink.snapshot()
				assert.Empty(t, changed)
				assert.Empty(t, deleted)
			})
		}
	}
}
