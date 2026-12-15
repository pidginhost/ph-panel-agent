package files

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/pidginhost/ph-panel-agent/internal/sites/sitefs"
)

// siteArchiveFD is the descriptor Site hands the worker its archive on: the
// first of exec.Cmd.ExtraFiles.
const siteArchiveFD = 3

// maxSiteRequestBytes bounds the request a site worker reads.
const maxSiteRequestBytes = 1 << 20

// Site runs one operation on a static site in the tenant's home, as the
// tenant. archive, when not nil, is handed to the worker as an open
// descriptor: staged uploads are root-only and outside every home, so the
// worker could not open them by name. A customer mistake comes back in
// Response.Error with a nil error; an error is a failure worth a retry.
func (w *WorkerClient) Site(ctx context.Context, t *TenantInfo, req sitefs.Request, archive *os.File) (*sitefs.Response, error) {
	// The worker cannot tell an archive on descriptor 3 from a file its
	// runtime opened there, so the archive is required here.
	if req.Op == sitefs.OpExtract && archive == nil {
		return nil, errors.New("site operation extract needs the archive")
	}
	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("encode site request: %w", err)
	}
	cmd, err := w.command(ctx, t, "site")
	if err != nil {
		return nil, err
	}
	cmd.Stdin = bytes.NewReader(body)
	if archive != nil {
		cmd.ExtraFiles = []*os.File{archive}
	}
	// stdout is the worker protocol. Diagnostics on stderr must not become
	// part of a successful JSON response.
	stderr := &stderrBuffer{}
	cmd.Stderr = stderr
	output, err := cmd.Output()
	if err != nil {
		// A worker killed by the context exits with a signal; the caller
		// needs to see that the call was cancelled.
		if cause := context.Cause(ctx); cause != nil {
			err = fmt.Errorf("%w: %w", err, cause)
		}
		return nil, workerFailure("site "+req.Op, stderr, err)
	}
	var resp sitefs.Response
	if err := json.Unmarshal(output, &resp); err != nil {
		return nil, fmt.Errorf("decode site worker output: %w", err)
	}
	return &resp, nil
}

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

	var resp sitefs.Response
	switch req.Op {
	case sitefs.OpExtract:
		// Site always hands an archive for this operation.
		archive := os.NewFile(siteArchiveFD, "archive")
		defer archive.Close() //nolint:errcheck // read-only
		resp.Extracted, err = sitefs.Extract(home, archive, req.Domain, req.ReleaseID, req.Limits, time.Now())
	default:
		return fmt.Errorf("unknown site operation %q", req.Op)
	}
	var mistake *sitefs.Error
	switch {
	case errors.As(err, &mistake):
		resp.Error = mistake
	case err != nil:
		return err
	}
	return json.NewEncoder(out).Encode(resp)
}
