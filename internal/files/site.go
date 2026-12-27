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
	"strings"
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
// with what stopped the rest in Response.Unfinished, for the log. For an
// account with revisions that field can also come with a mistake, as its cause.
func (w *WorkerClient) Site(ctx context.Context, t *TenantInfo, req sitefs.Request, archive *os.File) (*sitefs.Response, error) {
	// The worker checks the names too; checking them here keeps a bad one
	// from ever reaching a process that runs as the tenant.
	if err := CheckSiteRequest(req, archive); err != nil {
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
	stdout := &replyBuffer{max: maxSiteResponseBytes}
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
	if err := CheckSiteResponse(req, &resp); err != nil {
		return nil, workerFailure("site "+req.Op, stderr, err)
	}
	return &resp, nil
}

// hasRevisions reports whether sitefs.RunRevisions serves the request.
func hasRevisions(req sitefs.Request) bool { return req.Keep != nil && req.ManagedRoot == "" }

// CheckSiteRequest refuses names that are not a domain and release ids,
// before any worker starts. It is exported, as CheckSiteResponse is, for the
// tests that run a worker of their own.
func CheckSiteRequest(req sitefs.Request, archive *os.File) error {
	if req.Keep != nil {
		if *req.Keep < 0 || *req.Keep > sitefs.MaxRevisions {
			return fmt.Errorf("site operation %s keeps %d revisions, not from 0 to %d", req.Op, *req.Keep, sitefs.MaxRevisions)
		}
		if req.QuotaFree != nil && *req.QuotaFree > sitefs.MaxUsageBytes {
			return fmt.Errorf("site operation %s has %d bytes of free quota", req.Op, *req.QuotaFree)
		}
	}
	revisions := hasRevisions(req)
	if req.NoVolume && !revisions {
		return fmt.Errorf("site operation %s has no use for a missing release volume", req.Op)
	}
	if req.NoReleaseRoot && !req.NoVolume {
		return fmt.Errorf("site operation %s has something on a release volume that the node does not have", req.Op)
	}
	if req.QuotaFree != nil && req.Keep == nil {
		return fmt.Errorf("site operation %s has a free quota without revisions", req.Op)
	}
	if req.Accept && (!revisions || req.Op != sitefs.OpRestore) {
		return fmt.Errorf("site operation %s has nothing to accept", req.Op)
	}
	switch req.Op {
	case sitefs.OpAdopt:
		if req.Keep == nil || req.ManagedRoot == "" {
			return errors.New("site operation adopt needs the release volume and the revisions to keep")
		}
	case sitefs.OpMakeRoom:
		if req.Keep == nil || req.ManagedRoot == "" {
			return errors.New("site operation make-room is for sites on the release volume and accounts with revisions")
		}
	case sitefs.OpPurge:
		if req.Keep == nil || *req.Keep != 0 {
			return errors.New("site operation purge is for accounts that keep no revisions")
		}
	case sitefs.OpDiscard:
		if req.Keep == nil {
			return errors.New("site operation discard is for accounts with revisions")
		}
	case sitefs.OpSettle, sitefs.OpRestore, sitefs.OpUsage:
		if !revisions {
			return fmt.Errorf("site operation %s is for accounts with revisions", req.Op)
		}
	}
	if req.Op == sitefs.OpUsage || req.Op == sitefs.OpPurge {
		if req.Domain != "" {
			return fmt.Errorf("site operation %s is for the whole account", req.Op)
		}
		return nil
	}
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
	case sitefs.OpActivate, sitefs.OpPrepare, sitefs.OpCommit, sitefs.OpDeleteRelease, sitefs.OpRestore, sitefs.OpDiscard,
		sitefs.OpMakeRoom:
		ids = []string{req.ReleaseID}
	case sitefs.OpInspect, sitefs.OpSettle, sitefs.OpAdopt:
		// Without a release id an inspect describes the live version, and the
		// others have none to spare.
		if req.ReleaseID != "" {
			ids = []string{req.ReleaseID}
		}
	case sitefs.OpSetLinks, sitefs.OpUndo:
		if req.Links == nil {
			return errors.New("site operation set-links needs the links")
		}
		// An empty id removes that link.
		for _, id := range []string{req.Links.Current, req.Links.Previous, req.Links.PreviousAssets, req.Links.PreviousManaged} {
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

// CheckSiteResponse makes sure an answer holds either a mistake the panel
// knows how to show, or that the node is full, or the result the operation
// promises, with names the agent can use.
func CheckSiteResponse(req sitefs.Request, resp *sitefs.Response) error {
	if inv := resp.Inventory; inv != nil {
		if req.Op != sitefs.OpInventory || !reflect.DeepEqual(resp, &sitefs.Response{Done: true, Inventory: inv}) ||
			(inv.Base != "" && !sitefs.ValidReleaseID(inv.Base)) || (inv.Base == "" && len(inv.Hashes) > 0) ||
			(inv.Complete && len(inv.Hashes) == 0) ||
			len(inv.Hashes)%32 != 0 || len(inv.Hashes) > 32*sitefs.MaxEntries {
			return errors.New("invalid live site inventory")
		}
	}
	revisions := hasRevisions(req)
	noted := revisions || req.Op == sitefs.OpMakeRoom || req.Op == sitefs.OpAdopt
	if mistake := resp.Error; mistake != nil {
		switch {
		case resp.Done || resp.NodeFull || resp.Extracted != nil || resp.Release != nil || resp.Releases != nil || resp.Links != nil ||
			resp.Retired || resp.Managed || resp.Pending || resp.Usage != nil || !noted && (resp.Removed != nil || resp.Unfinished != ""):
			return errors.New("its answer holds both a mistake and a result")
		case !mistake.Code.Known():
			return fmt.Errorf("its answer has the unknown code %q", mistake.Code)
		case mistake.Message == "":
			return errors.New("its answer has a mistake without a message")
		case mistake.Line < 0:
			return fmt.Errorf("its answer has the line %d", mistake.Line)
		}
		if err := mistake.CheckPaths(); err != nil {
			return fmt.Errorf("its answer has a mistake with bad details: %w", err)
		}
		if err := checkUnfinished(resp.Unfinished); err != nil {
			return err
		}
		return checkRemoved(req, resp.Removed)
	}
	if resp.NodeFull {
		rest := *resp
		if noted {
			// The log needs what the operation went on without.
			rest.Unfinished, rest.Removed = "", nil
		}
		if !reflect.DeepEqual(rest, sitefs.Response{NodeFull: true}) {
			return errors.New("its answer holds both a full node and a result")
		}
		if err := checkUnfinished(resp.Unfinished); err != nil {
			return err
		}
		return checkRemoved(req, resp.Removed)
	}
	if !resp.Done {
		return errors.New("its answer holds neither a mistake nor a finished operation")
	}
	if resp.Managed && req.Op != sitefs.OpAdopt {
		if !revisions || req.Domain == "" || !reflect.DeepEqual(resp, &sitefs.Response{Done: true, Managed: true}) {
			return errors.New("its answer has a site on the release volume that nobody moves")
		}
		return nil
	}
	if resp.Unfinished != "" && !mayBeUnfinished(req) {
		return errors.New("its answer says the operation is unfinished")
	}
	if err := checkUnfinished(resp.Unfinished); err != nil {
		return err
	}
	if err := checkRemoved(req, resp.Removed); err != nil {
		return err
	}
	switch req.Op {
	case sitefs.OpAdopt, sitefs.OpMakeRoom, sitefs.OpPurge:
		rest := *resp
		rest.Managed, rest.Removed, rest.Unfinished = false, nil, ""
		if !reflect.DeepEqual(rest, sitefs.Response{Done: true}) {
			return fmt.Errorf("its answer has another result than operation %s", req.Op)
		}
		return nil
	}
	if resp.Pending && (!revisions || req.Op != sitefs.OpSettle && req.Op != sitefs.OpPrune) {
		return errors.New("its answer has a pending version that nobody asked for")
	}
	if id := resp.Unreachable; id != "" && (!revisions || !req.NoReleaseRoot || !sitefs.ValidReleaseID(id)) {
		return fmt.Errorf("its answer has version %q out of reach", id)
	}
	if resp.Retired && (req.Keep == nil || req.Op != sitefs.OpInspect || req.ReleaseID == "" || resp.Release != nil) {
		return errors.New("its answer has a retired version that nobody asked for")
	}
	if req.Op == sitefs.OpUsage || resp.Usage != nil {
		return checkUsage(req, resp)
	}
	switch req.Op {
	case sitefs.OpInventory:
		if resp.Inventory == nil {
			return errors.New("missing site inventory")
		}
	case sitefs.OpExtract, sitefs.OpRestore:
		if resp.Extracted == nil {
			return errors.New("its answer has no extracted version")
		}
		if n := resp.Extracted.HTMLFiles; n != 0 && (req.Op != sitefs.OpRestore || n < 0 || n > 2) {
			return fmt.Errorf("its answer has %d HTML files in the version it made", n)
		}
	case sitefs.OpInspect:
		if resp.Retired {
			return nil
		}
		return checkInspected(req, resp.Release)
	case sitefs.OpActivate, sitefs.OpPrepare, sitefs.OpCommit, sitefs.OpUndo:
		if resp.Links == nil {
			return errors.New("its answer has no links")
		}
		for _, id := range []string{resp.Links.Current, resp.Links.Previous, resp.Links.PreviousAssets, resp.Links.PreviousManaged} {
			if id != "" && !sitefs.ValidReleaseID(id) {
				return fmt.Errorf("its answer has a link to %q", id)
			}
		}
		if resp.Links.PreviousManaged != "" && !req.NoReleaseRoot {
			return errors.New("its answer has a link to the release volume")
		}
	case sitefs.OpList:
		seen := make(map[string]bool, len(resp.Releases))
		live, previous := 0, 0
		for i := range resp.Releases {
			r := &resp.Releases[i]
			if err := checkRelease(req, r); err != nil {
				return err
			}
			if seen[r.ID] {
				return fmt.Errorf("its answer lists version %q twice", r.ID)
			}
			seen[r.ID] = true
			if r.Live {
				live++
			}
			if r.Previous {
				previous++
			}
		}
		if revisions && (live > 1 || previous > 1) {
			return fmt.Errorf("its answer lists %d live and %d previous versions", live, previous)
		}
	}
	return nil
}

// mayBeUnfinished reports whether the operation may say beside its result what
// it could not do. Without revisions only a prune does, and on the release
// volume an adopt, a making of room, a purge and what takes a stopped adoption
// back.
func mayBeUnfinished(req sitefs.Request) bool {
	if !hasRevisions(req) {
		switch req.Op {
		case sitefs.OpPrune, sitefs.OpAdopt, sitefs.OpMakeRoom, sitefs.OpPurge:
			return true
		case sitefs.OpRecover, sitefs.OpPrepare, sitefs.OpDeleteRelease:
			return req.Keep != nil
		}
		return false
	}
	switch req.Op {
	case sitefs.OpExtract, sitefs.OpRestore, sitefs.OpActivate, sitefs.OpSetLinks, sitefs.OpSettle, sitefs.OpPrune,
		sitefs.OpInspect, sitefs.OpList, sitefs.OpDeleteRelease, sitefs.OpPurge, sitefs.OpUsage:
		return true
	}
	return false
}

func checkUnfinished(note string) error {
	if len(note) > sitefs.MaxUnfinishedBytes {
		return fmt.Errorf("its answer has an unfinished note of %d bytes", len(note))
	}
	return nil
}

// checkRemoved checks the versions an operation says it removed. Without
// revisions only a prune does and on the release volume an adopt; with them
// every operation that settles or makes room on a full quota, which can remove
// those of the account's other sites as "<domain>/<id>".
func checkRemoved(req sitefs.Request, removed []string) error {
	if len(removed) == 0 {
		return nil
	}
	may := req.Op == sitefs.OpPrune || req.Op == sitefs.OpAdopt || req.Op == sitefs.OpMakeRoom
	if hasRevisions(req) {
		switch req.Op {
		case sitefs.OpExtract, sitefs.OpRestore, sitefs.OpActivate, sitefs.OpSettle, sitefs.OpDeleteRelease:
			may = true
		}
	}
	if !may {
		return fmt.Errorf("its answer has removed versions in operation %s", req.Op)
	}
	if len(removed) > sitefs.MaxEntries {
		return fmt.Errorf("its answer has removed %d versions", len(removed))
	}
	seen := make(map[string]bool, len(removed))
	for _, name := range removed {
		id := name
		if domain, rest, other := strings.Cut(name, "/"); other {
			if !hasRevisions(req) && req.Op != sitefs.OpMakeRoom || !sitefs.ValidDomain(domain) || domain == req.Domain {
				return fmt.Errorf("its answer has removed %q", name)
			}
			id = rest
		}
		if !sitefs.ValidReleaseID(id) {
			return fmt.Errorf("its answer has removed %q", name)
		}
		if seen[name] {
			return fmt.Errorf("its answer has removed %q twice", name)
		}
		seen[name] = true
	}
	return nil
}

// checkUsage checks an answer with a usage, which stands alone but for a note.
func checkUsage(req sitefs.Request, resp *sitefs.Response) error {
	u := resp.Usage
	switch {
	case u == nil:
		return errors.New("its answer has no usage")
	case req.Op != sitefs.OpUsage || !hasRevisions(req) || !reflect.DeepEqual(resp, &sitefs.Response{Done: true, Usage: u, Unfinished: resp.Unfinished}):
		return errors.New("its answer has a usage beside another result")
	case u.Revisions < 0 || u.Revisions > sitefs.MaxUsageRevisions || u.Bytes > sitefs.MaxUsageBytes:
		return fmt.Errorf("its answer has a usage of %d revisions and %d bytes", u.Revisions, u.Bytes)
	}
	return nil
}

// checkInspected checks the version an inspect answered: the one asked
// for, or the live one, which may be none.
func checkInspected(req sitefs.Request, r *sitefs.Release) error {
	asked := req.ReleaseID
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
	return checkRelease(req, r)
}

func checkRelease(req sitefs.Request, r *sitefs.Release) error {
	revision := r.Revision || r.Stored != 0 || r.Incomplete
	switch {
	case !sitefs.ValidReleaseID(r.ID):
		return fmt.Errorf("its answer has the version %q", r.ID)
	case r.Files < 0 || r.Files > sitefs.MaxEntries:
		return fmt.Errorf("its answer has %d files in version %q", r.Files, r.ID)
	case r.HTMLFiles < 0 || r.HTMLFiles > 2:
		// The count stops at 2.
		return fmt.Errorf("its answer has %d HTML files in version %q", r.HTMLFiles, r.ID)
	case revision && !hasRevisions(req):
		return fmt.Errorf("its answer has the revision %q of an account without any", r.ID)
	case hasRevisions(req) && r.Live && (revision || r.Previous):
		return fmt.Errorf("its answer has version %q both live and replaced", r.ID)
	case r.Stored > sitefs.MaxUsageBytes:
		return fmt.Errorf("its answer has %d bytes stored for version %q", r.Stored, r.ID)
	}
	return nil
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
