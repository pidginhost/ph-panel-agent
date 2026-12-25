package migration

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
)

// metadataLimitBytes bounds the filtered tar. cPanel's configuration files are
// small; anything larger means a malformed or hostile archive, and the panel
// must not be asked to buffer it.
const metadataLimitBytes = 64 << 20

const metadataHeaderBytes = 512

// metadataWriter counts the uncompressed tar, including PAX records,
// padding and end blocks. A header alone cannot predict what tar.Writer emits.
type metadataWriter struct {
	dst            io.Writer
	limit, written int64
}

func (w *metadataWriter) check(size int64) error {
	if size > w.limit-w.written {
		return status.Errorf(codes.ResourceExhausted, "metadata exceeds %d bytes", w.limit)
	}
	return nil
}

func (w *metadataWriter) Write(p []byte) (int, error) {
	if err := w.check(int64(len(p))); err != nil {
		return 0, err
	}
	n, err := w.dst.Write(p)
	w.written += int64(n)
	return n, err
}

const metadataChunkBytes = 64 << 10

// .htaccess files travel with their bodies so the panel can report what the
// site relied on. A file over htaccessMaxBytes, or past the htaccessMaxFiles
// first ones, goes as its name only, marked with why under
// htaccessOmittedPAXKey; the panel reports it as not checked.
const (
	htaccessMaxBytes        = 256 << 10
	htaccessMaxFiles        = 2000
	htaccessOmittedPAXKey   = "PHPANEL.omitted"
	htaccessOmittedTooLarge = "too-large"
	htaccessOmittedTooMany  = "too-many"
)

// FilterMetadata copies from a cPanel backup only what the panel's parser
// reads: cPanel's configuration entries and the account's .htaccess files
// verbatim, plus a zero-length entry for every database dump. The parser
// discovers databases from the dump entry's name and never opens its body, so
// dropping the body loses nothing and keeps the transfer small. If that ever changes, the panel-side contract test
// catches it.
func FilterMetadata(src io.Reader, dst io.Writer) error {
	return filterMetadata(src, dst, metadataLimitBytes)
}

// filterMetadata takes its budget as an argument so a test can drive the
// bound with a handful of entries rather than by building the tens of
// megabytes of archive the production limit would need.
func filterMetadata(src io.Reader, dst io.Writer, limit int64) error {
	return filterMetadataContext(context.Background(), src, dst, limit)
}

func filterMetadataContext(ctx context.Context, src io.Reader, dst io.Writer, limit int64) error {
	gzr, err := gzip.NewReader(contextReader{ctx, src})
	if err != nil {
		return fmt.Errorf("open archive gzip: %w", err)
	}
	defer gzr.Close() //nolint:errcheck

	gzw := gzip.NewWriter(dst)
	budget := &metadataWriter{dst: gzw, limit: limit}
	tw := tar.NewWriter(budget)
	tr := tar.NewReader(contextReader{ctx, gzr})

	htaccessFiles := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("read archive entry: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}

		var keepBody bool
		omitted := ""
		if isHtaccessEntry(hdr.Name) {
			htaccessFiles++
			switch {
			case htaccessFiles > htaccessMaxFiles:
				omitted = htaccessOmittedTooMany
			case hdr.Size > htaccessMaxBytes:
				omitted = htaccessOmittedTooLarge
			default:
				keepBody = true
			}
		} else {
			keepBody = isConfigEntry(hdr.Name)
		}
		keepName := keepBody || omitted != "" || isDumpEntry(hdr.Name)
		if !keepName {
			continue
		}

		out := *hdr
		out.Size = 0
		if _, forged := out.PAXRecords[htaccessOmittedPAXKey]; forged {
			// The mark is the agent's to set; the archive is the tenant's.
			out.PAXRecords = maps.Clone(out.PAXRecords)
			delete(out.PAXRecords, htaccessOmittedPAXKey)
		}
		if omitted != "" {
			out.PAXRecords = map[string]string{htaccessOmittedPAXKey: omitted}
			out.Format = tar.FormatPAX
		}
		if keepBody {
			out.Size = hdr.Size
			if err := budget.check(out.Size); err != nil {
				return err
			}
		}
		if err := tw.WriteHeader(&out); err != nil {
			return fmt.Errorf("write metadata header %s: %w", hdr.Name, err)
		}
		if keepBody {
			if _, err := io.Copy(tw, io.LimitReader(contextReader{ctx, tr}, hdr.Size)); err != nil { // #nosec G110 -- bounded by hdr.Size and the running budget
				return fmt.Errorf("copy metadata body %s: %w", hdr.Name, err)
			}
		}
	}

	if err := tw.Close(); err != nil {
		return fmt.Errorf("close metadata tar: %w", err)
	}
	if err := gzw.Close(); err != nil {
		return fmt.Errorf("close metadata gzip: %w", err)
	}
	return nil
}

// isConfigEntry reports the entries the panel's parser actually reads. Real
// archives root every config path at a "cpmove-USER/" component, but the
// panel's own matcher works by path suffix and tolerates that root being
// absent, so a match at index 0 or 1 is accepted here too. Anything deeper
// is tenant site content that merely happens to share a directory name (a
// document root containing its own "userdata/" or "mysql.sql", say) and
// must not be mistaken for cPanel's control files.
func isConfigEntry(name string) bool {
	segs := strings.Split(path.Clean(name), "/")
	n := len(segs)
	base := segs[n-1]

	// mysql.sql is only ever cPanel's own grants file at the archive top
	// level: "mysql.sql" or "<root>/mysql.sql".
	if base == "mysql.sql" && n <= 2 {
		return true
	}

	for i := 0; i <= 1 && i < n-1; i++ {
		switch {
		case segs[i] == "userdata":
			return true
		case segs[i] == "cp" && i == n-2:
			return true
		case segs[i] == "dnszones" && i == n-2 && strings.HasSuffix(base, ".db"):
			return true
		case segs[i] == "homedir" && i+2 < n && segs[i+1] == "etc":
			return true
		}
	}
	return false
}

// isHtaccessEntry reports an .htaccess file in the account's home: a
// "homedir" directory at the archive root, anchored like isConfigEntry, at any
// depth below it.
func isHtaccessEntry(name string) bool {
	segs := strings.Split(path.Clean(name), "/")
	n := len(segs)
	if segs[n-1] != ".htaccess" {
		return false
	}
	return (n >= 2 && segs[0] == "homedir") || (n >= 3 && segs[1] == "homedir")
}

// isDumpEntry reports a database dump, whose name is kept and body dropped.
// Anchored the same way as isConfigEntry: only a mysql/psql directory at the
// archive root is a real dump, not one buried inside a tenant's document
// root (e.g. a backup plugin's own "mysql/dump.sql").
func isDumpEntry(name string) bool {
	segs := strings.Split(path.Clean(name), "/")
	n := len(segs)
	base := segs[n-1]
	if !strings.HasSuffix(base, ".sql") {
		return false
	}
	for i := 0; i <= 1 && i < n-1; i++ {
		if (segs[i] == "mysql" || segs[i] == "psql") && i == n-2 {
			return true
		}
	}
	return false
}

// ExtractMetadata streams the filtered tar to the panel. The pipe's read end
// is always closed, even on an early return (a broken or cancelled client
// stream is routine): otherwise FilterMetadata blocks forever writing into a
// pipe nobody drains, leaking the goroutine and the open archive handle.
func (s *Service) ExtractMetadata(req *agentv1.ExtractMetadataRequest, stream agentv1.MigrationService_ExtractMetadataServer) error {
	// Held for the whole walk: the archive stays open across it, so the slot
	// must not be swept out from under the read or rewritten by a concurrent
	// upload.
	slot, release, err := s.staging.Acquire(req.GetStagingId())
	if err != nil {
		return err
	}
	defer release()

	f, err := os.Open(slot.ArchivePath()) // #nosec G304 -- agent-owned staging path
	if err != nil {
		return status.Errorf(codes.Internal, "open staged archive: %v", err)
	}
	defer f.Close() //nolint:errcheck

	ctx, cancel := context.WithCancel(stream.Context())
	pr, pw := io.Pipe()
	done := make(chan struct{})
	defer func() {
		cancel()
		pr.Close() //nolint:errcheck // PipeReader.Close always returns nil
		<-done
	}()
	go func() {
		defer close(done)
		pw.CloseWithError(filterMetadataContext(ctx, f, pw, metadataLimitBytes)) //nolint:errcheck
	}()

	buf := make([]byte, metadataChunkBytes)
	for {
		n, err := pr.Read(buf)
		if ctx.Err() != nil {
			return status.FromContextError(ctx.Err()).Err()
		}
		if n > 0 {
			if sendErr := stream.Send(&agentv1.MetadataChunk{Data: buf[:n]}); sendErr != nil {
				return status.Errorf(codes.Unavailable, "send metadata chunk: %v", sendErr)
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			// CloseWithError hands the filter's own error back verbatim, so a
			// refusal it already coded keeps that code; anything else is this
			// node failing to read its own staged archive.
			if _, coded := status.FromError(err); coded {
				return err
			}
			return status.Errorf(codes.Internal, "read filtered metadata: %v", err)
		}
	}
}
