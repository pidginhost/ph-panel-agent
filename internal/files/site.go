package files

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"time"

	"github.com/pidginhost/ph-panel-agent/internal/sites/sitefs"
)

// siteArchiveFD is the descriptor Site hands the worker its archive on: the
// first of exec.Cmd.ExtraFiles.
const siteArchiveFD = 3

// maxSiteRequestBytes bounds the request a site worker reads.
const maxSiteRequestBytes = 1 << 20

// maxSiteResponseBytes bounds what the agent reads of a site worker's
// answer. The largest answers carry a 64 KiB settings file, in base64, or
// the list of kept versions; both are far below this.
const maxSiteResponseBytes = 4 << 20

// siteWaitDelay is how long the pipes of a killed site worker may stay open.
const siteWaitDelay = time.Second

// Site runs one operation on a static site in the tenant's home, as the
// tenant. archive, when not nil, is handed to the worker as an open
// descriptor: staged uploads are root-only and outside every home, so the
// worker could not open them by name. A customer mistake comes back in
// Response.Error and a full disk of the node in Response.NodeFull, with a
// nil error; an error is a failure worth a retry. A
// prune that removed some versions but not all answers what it removed,
// with what stopped the rest in Response.Unfinished, for the log.
func (w *WorkerClient) Site(ctx context.Context, t *TenantInfo, req sitefs.Request, archive *os.File) (*sitefs.Response, error) {
	// The worker checks the names too; checking them here keeps a bad one
	// from ever reaching a process that runs as the tenant.
	if err := checkSiteRequest(req, archive); err != nil {
		return nil, err
	}
	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("encode site request: %w", err)
	}
	cmd, err := w.command(ctx, t, "site")
	if err != nil {
		return nil, err
	}
	// The worker is killed when the context ends, but a child it left
	// behind can hold its stdout and stderr open; WaitDelay closes them so
	// the call still returns. Nothing is left to wait for by then, and a
	// switch of links holds the node's config lock meanwhile.
	cmd.WaitDelay = siteWaitDelay
	cmd.Stdin = bytes.NewReader(body)
	if archive != nil {
		cmd.ExtraFiles = []*os.File{archive}
	}
	// stdout is the worker protocol. Diagnostics on stderr must not become
	// part of a successful JSON response.
	stderr := &stderrBuffer{}
	cmd.Stderr = stderr
	// The worker runs as the tenant: its answer is untrusted, and reading
	// stops at a size no honest answer reaches.
	stdout := &siteResponseBuffer{}
	cmd.Stdout = stdout
	err = cmd.Run()
	if stdout.overflow {
		return nil, workerFailure("site "+req.Op, stderr,
			fmt.Errorf("its answer is more than %d MiB", maxSiteResponseBytes>>20))
	}
	if err != nil {
		// A worker killed by the context exits with a signal; the caller
		// needs to see that the call was cancelled.
		if cause := context.Cause(ctx); cause != nil {
			err = fmt.Errorf("%w: %w", err, cause)
		}
		return nil, workerFailure("site "+req.Op, stderr, err)
	}
	var resp sitefs.Response
	if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil {
		return nil, workerFailure("site "+req.Op, stderr, fmt.Errorf("decode its answer: %w", err))
	}
	if err := checkSiteResponse(req, &resp); err != nil {
		return nil, workerFailure("site "+req.Op, stderr, err)
	}
	return &resp, nil
}

// checkSiteRequest refuses names that are not a domain and release ids,
// before any worker starts.
func checkSiteRequest(req sitefs.Request, archive *os.File) error {
	if !sitefs.ValidDomain(req.Domain) {
		return fmt.Errorf("site %q is not a domain name", req.Domain)
	}
	var ids []string
	switch req.Op {
	case sitefs.OpExtract:
		// The worker cannot tell an archive on descriptor 3 from a file
		// its runtime opened there, so the archive is required here.
		if archive == nil {
			return errors.New("site operation extract needs the archive")
		}
		ids = []string{req.ReleaseID}
	case sitefs.OpActivate, sitefs.OpPrepare, sitefs.OpCommit, sitefs.OpDeleteRelease:
		ids = []string{req.ReleaseID}
	case sitefs.OpInspect:
		// Without a release id it describes the live version.
		if req.ReleaseID != "" {
			ids = []string{req.ReleaseID}
		}
	case sitefs.OpSetLinks, sitefs.OpUndo:
		if req.Links == nil {
			return errors.New("site operation set-links needs the links")
		}
		// An empty id removes that link.
		for _, id := range []string{req.Links.Current, req.Links.Previous} {
			if id != "" {
				ids = append(ids, id)
			}
		}
	}
	for _, id := range ids {
		if !sitefs.ValidReleaseID(id) {
			return fmt.Errorf("release id %q is not a lower-case UUID", id)
		}
	}
	return nil
}

// checkSiteResponse makes sure an answer holds either a mistake the panel
// knows how to show, or that the node is full, or the result the operation
// promises, with names the agent can use.
func checkSiteResponse(req sitefs.Request, resp *sitefs.Response) error {
	if inv := resp.Inventory; inv != nil {
		if req.Op != sitefs.OpInventory || !reflect.DeepEqual(resp, &sitefs.Response{Done: true, Inventory: inv}) ||
			(inv.Base != "" && !sitefs.ValidReleaseID(inv.Base)) || (inv.Base == "" && len(inv.Hashes) > 0) ||
			(inv.Complete && len(inv.Hashes) == 0) ||
			len(inv.Hashes)%32 != 0 || len(inv.Hashes) > 32*sitefs.MaxEntries {
			return errors.New("invalid live site inventory")
		}
	}
	if mistake := resp.Error; mistake != nil {
		switch {
		case resp.Done || resp.NodeFull || resp.Extracted != nil || resp.Release != nil || resp.Releases != nil || resp.Links != nil ||
			resp.Removed != nil || resp.Unfinished != "":
			return errors.New("its answer holds both a mistake and a result")
		case !mistake.Code.Known():
			return fmt.Errorf("its answer has the unknown code %q", mistake.Code)
		case mistake.Message == "":
			return errors.New("its answer has a mistake without a message")
		case mistake.Line < 0:
			return fmt.Errorf("its answer has the line %d", mistake.Line)
		}
		return nil
	}
	if resp.NodeFull {
		if !reflect.DeepEqual(resp, &sitefs.Response{NodeFull: true}) {
			return errors.New("its answer holds both a full node and a result")
		}
		return nil
	}
	if !resp.Done {
		return errors.New("its answer holds neither a mistake nor a finished operation")
	}
	// Only a prune reports what it could not do beside what it did.
	switch {
	case resp.Unfinished != "" && req.Op != sitefs.OpPrune:
		return errors.New("its answer says the operation is unfinished")
	case len(resp.Unfinished) > sitefs.MaxUnfinishedBytes:
		return fmt.Errorf("its answer has an unfinished note of %d bytes", len(resp.Unfinished))
	}
	switch req.Op {
	case sitefs.OpInventory:
		if resp.Inventory == nil {
			return errors.New("missing site inventory")
		}
	case sitefs.OpExtract:
		if resp.Extracted == nil {
			return errors.New("its answer has no extracted version")
		}
	case sitefs.OpInspect:
		return checkInspected(req.ReleaseID, resp.Release)
	case sitefs.OpActivate, sitefs.OpPrepare, sitefs.OpCommit, sitefs.OpUndo:
		if resp.Links == nil {
			return errors.New("its answer has no links")
		}
		for _, id := range []string{resp.Links.Current, resp.Links.Previous} {
			if id != "" && !sitefs.ValidReleaseID(id) {
				return fmt.Errorf("its answer has a link to %q", id)
			}
		}
	case sitefs.OpList:
		seen := make(map[string]bool, len(resp.Releases))
		for i := range resp.Releases {
			r := &resp.Releases[i]
			if err := checkRelease(r); err != nil {
				return err
			}
			if seen[r.ID] {
				return fmt.Errorf("its answer lists version %q twice", r.ID)
			}
			seen[r.ID] = true
		}
	case sitefs.OpPrune:
		for _, id := range resp.Removed {
			if !sitefs.ValidReleaseID(id) {
				return fmt.Errorf("its answer has removed %q", id)
			}
		}
	}
	return nil
}

// checkInspected checks the version an inspect answered: the one asked
// for, or the live one, which may be none.
func checkInspected(asked string, r *sitefs.Release) error {
	switch {
	case r == nil && asked != "":
		return errors.New("its answer has no version")
	case r == nil:
		return nil
	case asked != "" && r.ID != asked:
		return fmt.Errorf("its answer describes version %q", r.ID)
	case asked == "" && !r.Live:
		return fmt.Errorf("its answer describes version %q, which is not live", r.ID)
	}
	return checkRelease(r)
}

func checkRelease(r *sitefs.Release) error {
	switch {
	case !sitefs.ValidReleaseID(r.ID):
		return fmt.Errorf("its answer has the version %q", r.ID)
	case r.Files < 0 || r.Files > sitefs.MaxEntries:
		return fmt.Errorf("its answer has %d files in version %q", r.Files, r.ID)
	case r.HTMLFiles < 0 || r.HTMLFiles > 2:
		// The count stops at 2.
		return fmt.Errorf("its answer has %d HTML files in version %q", r.HTMLFiles, r.ID)
	}
	return nil
}

// siteResponseBuffer keeps a site worker's answer up to
// maxSiteResponseBytes. A longer answer fails the write, which closes the
// pipe so the worker cannot keep the agent reading. The buffer is a field,
// not embedded: an embedded bytes.Buffer would lend its ReadFrom to
// io.Copy, which would then read past the limit.
type siteResponseBuffer struct {
	buf      bytes.Buffer
	overflow bool
}

func (b *siteResponseBuffer) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) > maxSiteResponseBytes {
		b.overflow = true
		return 0, errors.New("site worker answer too long")
	}
	return b.buf.Write(p)
}

func (b *siteResponseBuffer) Bytes() []byte { return b.buf.Bytes() }

// runSite is the worker side of Site. The tenant home is the only path it
// names; everything below it is reached through the os.Root of the home.
func runSite(in io.Reader, out io.Writer, baseDir string) error {
	var req sitefs.Request
	dec := json.NewDecoder(io.LimitReader(in, maxSiteRequestBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return fmt.Errorf("decode site request: %w", err)
	}
	home, err := os.OpenRoot(baseDir)
	if err != nil {
		return fmt.Errorf("open tenant home: %w", err)
	}
	defer home.Close() //nolint:errcheck // nothing is written through the home handle itself

	var archive *os.File
	if req.Op == sitefs.OpExtract {
		// Site always hands an archive for this operation.
		archive = os.NewFile(siteArchiveFD, "archive")
		defer archive.Close() //nolint:errcheck // read-only
	}
	var resp *sitefs.Response
	if req.ManagedRoot != "" {
		store, e := openManagedVolume(home, req.ManagedRoot)
		if e != nil {
			return e
		}
		defer store.Close() //nolint:errcheck // directory handle
		resp, err = sitefs.RunManaged(home, store, req, archive, time.Now())
	} else {
		resp, err = sitefs.Run(home, req, archive, time.Now())
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(resp)
}
