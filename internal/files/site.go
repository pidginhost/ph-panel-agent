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

// maxSiteResponseBytes bounds what the agent reads of a site worker's
// answer. The largest answers carry a 64 KiB settings file, in base64, or
// the list of kept versions; both are far below this.
const maxSiteResponseBytes = 4 << 20

// Site runs one operation on a static site in the tenant's home, as the
// tenant. archive, when not nil, is handed to the worker as an open
// descriptor: staged uploads are root-only and outside every home, so the
// worker could not open them by name. A customer mistake comes back in
// Response.Error with a nil error; an error is a failure worth a retry.
func (w *WorkerClient) Site(ctx context.Context, t *TenantInfo, req sitefs.Request, archive *os.File) (*sitefs.Response, error) {
	// The worker cannot tell an archive on descriptor 3 from a file its
	// runtime opened there, so the archive is required here.
	if req.Op == sitefs.OpExtract {
		if archive == nil {
			return nil, errors.New("site operation extract needs the archive")
		}
		// The worker checks the names too; checking them here keeps a bad
		// one from ever reaching a process that runs as the tenant.
		if err := sitefs.CheckSite(req.Domain, req.ReleaseID); err != nil {
			return nil, err
		}
	} else if !sitefs.ValidDomain(req.Domain) {
		return nil, fmt.Errorf("site %q is not a domain name", req.Domain)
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
	// the call still returns.
	cmd.WaitDelay = w.waitDelay()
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
	if err := checkSiteResponse(req.Op, &resp); err != nil {
		return nil, workerFailure("site "+req.Op, stderr, err)
	}
	return &resp, nil
}

// checkSiteResponse makes sure an answer holds either a mistake the panel
// knows how to show or the result the operation promises.
func checkSiteResponse(op string, resp *sitefs.Response) error {
	if mistake := resp.Error; mistake != nil {
		switch {
		case resp.Extracted != nil || resp.Release != nil || resp.Releases != nil || resp.Links != nil:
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
	if op == sitefs.OpExtract && resp.Extracted == nil {
		return errors.New("its answer holds neither a mistake nor the extracted version")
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
