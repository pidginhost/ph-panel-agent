package draftimap

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fillRefsIndex builds a full index using ordinary bounded previews and
// attachment lists. A final padding row puts the encoded file at an exact
// byte boundary, including the trailing newline.
func fillRefsIndex(t *testing.T, records map[string]refsRecord, size int) []byte {
	t.Helper()
	hashes := make([]string, maxAttachmentsPerDraft)
	for i := range hashes {
		hashes[i] = fmt.Sprintf("%064x", i)
	}
	record := refsRecord{Revision: "11:1", Attachments: hashes, Subject: strings.Repeat("<", previewCap)}
	encoded, err := json.MarshalIndent(map[string]refsRecord{"filler-00000": record}, "", "  ")
	require.NoError(t, err)
	// Each further map entry costs the single-entry encoding minus its
	// braces/newlines, plus a comma and newline.
	entrySize := len(encoded) - 2
	for i := 0; i < size/entrySize-2; i++ {
		records[fmt.Sprintf("filler-%05d", i)] = record
	}
	records["padding"] = refsRecord{Revision: "11:2", Attachments: []string{}, Subject: "x"}
	body, err := json.MarshalIndent(records, "", "  ")
	require.NoError(t, err)
	require.Less(t, len(body), size)
	padding := records["padding"]
	padding.Subject = strings.Repeat("x", size-len(body))
	records["padding"] = padding
	body, err = json.MarshalIndent(records, "", "  ")
	require.NoError(t, err)
	body = append(body, '\n')
	require.Len(t, body, size)
	return body
}

func TestRefsWriteSizeLimit(t *testing.T) {
	for _, size := range []int{maxRefsFileBytes, maxRefsFileBytes + 1} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			id, paths := newTestIdentity(t)
			require.NoError(t, writeRefsFile(paths, sampleRefs(), id))
			before, err := os.ReadFile(paths.DraftBlobRefsFile)
			require.NoError(t, err)
			records := map[string]refsRecord{}
			fillRefsIndex(t, records, size)

			err = writeRefsFile(paths, records, id)
			if size > maxRefsFileBytes {
				require.ErrorContains(t, err, "exceeds")
				after, err := os.ReadFile(paths.DraftBlobRefsFile)
				require.NoError(t, err)
				assert.Equal(t, before, after)
			} else {
				require.NoError(t, err)
				info, err := os.Stat(paths.DraftBlobRefsFile)
				require.NoError(t, err)
				assert.EqualValues(t, size, info.Size())
			}
			_, err = referencedBlobs(paths, id)
			require.NoError(t, err, "every successful write must remain readable")
			entries, err := os.ReadDir(paths.MetaDir)
			require.NoError(t, err)
			for _, entry := range entries {
				assert.NotContains(t, entry.Name(), ".tmp-")
			}
		})
	}
}

func TestSaveRefSizeLimit(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prior   string
		exists  bool
		wantErr bool
	}{
		{name: "new draft", wantErr: true},
		{name: "growing draft", prior: "x", exists: true, wantErr: true},
		{name: "shrinking draft", prior: strings.Repeat("x", previewCap), exists: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			imap := newFakeIMAP()
			sink := &stubSink{}
			now := time.Date(2026, 5, 26, 0, 0, 0, 0, time.UTC)
			w, paths := newTestWrapper(t, imap, sink, staticTime(now))
			records := map[string]refsRecord{}
			input := SaveInput{DraftID: "target", MIMEBody: buildMIME(t, "target", strings.Repeat("y", 100), "", "", nil)}
			if tc.exists {
				input.IfMatch = &Revision{UIDValidity: 11, UID: 99}
				records["target"] = refsRecord{Revision: "11:99", Attachments: []string{}, Subject: tc.prior, UpdatedAt: now}
				imap.msgs[99] = buildMIME(t, "target", tc.prior, "", "", nil)
			}
			before := fillRefsIndex(t, records, maxRefsFileBytes)
			require.NoError(t, os.WriteFile(paths.DraftBlobRefsFile, before, 0o600))

			rev, err := w.Save(context.Background(), testMailbox, input)
			if tc.wantErr {
				require.ErrorContains(t, err, "exceeds")
				assert.Zero(t, rev)
				assert.Zero(t, imap.appendCount(), "refuse before appending an unindexed message")
				assert.Zero(t, imap.expungeCount())
				after, err := os.ReadFile(paths.DraftBlobRefsFile)
				require.NoError(t, err)
				assert.True(t, bytes.Equal(before, after), "keep the previous index intact")
				changed, deleted := sink.snapshot()
				assert.Empty(t, changed)
				assert.Empty(t, deleted)
			} else {
				require.NoError(t, err)
				body, _, gotRev, err := w.Get(context.Background(), testMailbox, "target")
				require.NoError(t, err)
				assert.Equal(t, input.MIMEBody, body)
				assert.Equal(t, rev, gotRev)
			}
			_, err = referencedBlobs(paths, w.identity)
			require.NoError(t, err)
		})
	}
}

func TestDeleteRefSizeLimitBeforeExpunge(t *testing.T) {
	imap := newFakeIMAP()
	sink := &stubSink{}
	w, paths := newTestWrapper(t, imap, sink, nil)
	records := map[string]refsRecord{
		"target": {Revision: "11:99", Attachments: []string{}},
	}
	fillRefsIndex(t, records, maxRefsFileBytes+1024)
	before, err := json.Marshal(records)
	require.NoError(t, err)
	require.Less(t, len(before), maxRefsFileBytes, "compact input must be readable")
	require.NoError(t, os.WriteFile(paths.DraftBlobRefsFile, before, 0o600))
	original := buildMIME(t, "target", "keep me", "", "", nil)
	imap.msgs[99] = original

	err = w.Delete(context.Background(), testMailbox, "target")
	require.ErrorContains(t, err, "exceeds")
	assert.Zero(t, imap.expungeCount())
	body, err := imap.Fetch(context.Background(), MailboxDrafts, 99)
	require.NoError(t, err, "the message must not even be marked deleted")
	assert.Equal(t, original, body)
	after, err := os.ReadFile(paths.DraftBlobRefsFile)
	require.NoError(t, err)
	assert.True(t, bytes.Equal(before, after))
	changed, deleted := sink.snapshot()
	assert.Empty(t, changed)
	assert.Empty(t, deleted)
}
