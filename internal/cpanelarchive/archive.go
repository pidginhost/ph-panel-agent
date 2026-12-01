// Package cpanelarchive reads a cPanel cpmove backup. It holds the two things
// that have to agree about where an account's data sits inside such an
// archive: the entry-name matcher, and the document-root extraction the
// privilege-dropped file worker runs on the destination node.
//
// A cPanel archive is attacker-controlled input — it crossed from another
// node, or was uploaded by a reseller — so its paths, link targets and
// permission bits are never trusted.
package cpanelarchive

import (
	"archive/tar"
	"compress/gzip"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
)

// docrootFileMode bounds what a document root file can be extracted as. AND
// against the header's mode rather than assigning it outright: a backup
// cannot make its own files more permissive than this (setuid, world-write,
// execute) but a header that was already stricter stays that way.
//
// docrootFileFloor is then OR-ed back in, because the AND alone can produce a
// file nothing can read: a header claiming 0o111 masks to 0o000, and the site
// that served fine on cPanel would arrive here unreadable.
const (
	docrootFileMode  = 0o644
	docrootFileFloor = 0o400
	// Ordinary tar blocking pads only a few KiB after its end marker. Allow
	// up to 1 MiB, but do not decompress an arbitrary bomb just to drain it.
	maxDocrootPadding = 1 << 20
)

// ExtractDocroot copies every regular file the archive stores under prefix
// into dest, and reports how many files were written. prefix is expressed the
// way the panel's own plan expresses it, relative to the account root; real
// cPanel backups wrap every entry in a "cpmove-USER/" directory and some do
// not, so RelPath accepts either. Everything else in the archive — other
// document roots, mail, cPanel's own config — is skipped without error.
//
// A zero count is not an error: the caller decides what a prefix matching
// nothing means, and for a migration that is a plan which does not describe
// this archive.
//
// home is an open handle on the tenant's home directory and dest is relative
// to it. Every write goes through that handle, so path resolution is enforced
// by os.Root rather than by comparing strings: symlinks can only resolve
// within the home. That stops a symlink the tenant planted in their own home
// from redirecting a write outside it: the lexical check below can only see
// the names the archive supplies, and
// "public_html/evil/x.conf" is a perfectly well-formed relative path even
// when "evil" is a symlink to /etc.
//
// archive is the gzipped tar stream. It is read once, start to finish, so a
// caller can hand over a pipe from a file it opened on the extractor's behalf
// rather than a path the extractor could not open itself.
func ExtractDocroot(home *os.Root, archive io.Reader, prefix, dest string) (int, error) {
	if prefix == "" {
		return 0, errors.New("document root needs an archive prefix")
	}

	gzr, err := gzip.NewReader(archive)
	if err != nil {
		return 0, fmt.Errorf("open archive gzip: %w", err)
	}
	defer gzr.Close() //nolint:errcheck

	cleanDest := path.Clean(dest)

	written := 0
	tr := tar.NewReader(gzr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return written, fmt.Errorf("read archive entry: %w", err)
		}

		// Match on the raw, uncleaned name before anything is cleaned: a
		// traversal payload like "prefix/../../../../etc/passwd" would have
		// its "prefix/" component cancelled out by cleaning, so a
		// path.Clean done before this check would make it look like it is
		// not under prefix at all, letting it slip past as "not in scope"
		// instead of being caught by the containment check below.
		rest, ok := RelPath(hdr.Name, prefix)
		if !ok || rest == "" {
			// Not in scope, or the document root's own directory entry:
			// either way there is nothing to extract from it.
			continue
		}

		// path.Clean is where a traversal payload's "../" segments actually
		// resolve. Everything before this point only decided what is in
		// scope; this keeps an entry inside the document root it was asked
		// for, while the *os.Root keeps it inside the tenant home.
		rel := path.Clean(rest)
		if rel == "." {
			continue
		}
		if rel == ".." || strings.HasPrefix(rel, "../") || path.IsAbs(rel) {
			return written, fmt.Errorf("archive entry %q escapes destination %s", hdr.Name, dest)
		}
		target := path.Join(cleanDest, rel)

		// A cPanel backup's symlinks and hard links can point anywhere on
		// the source system; a tenant's document root does not need them
		// reconstructed to serve a site, so every non-regular entry
		// (symlink, hard link, device node, FIFO, directory) is dropped
		// once it has cleared the containment check above.
		if hdr.Typeflag != tar.TypeReg {
			continue
		}

		// 0755 rather than something tighter: the docroot is served by nginx
		// and executed by the tenant's php-fpm, and both need traverse on the
		// directory.
		if err := home.MkdirAll(path.Dir(target), 0o755); err != nil {
			return written, fmt.Errorf("create parent directory for %s: %w", target, err)
		}
		mode := os.FileMode(hdr.Mode&docrootFileMode | docrootFileFloor) // #nosec G115 -- masked against docrootFileMode (0o644) before the int64->uint32 conversion, so the converted value is always in [0o400, 0o644] regardless of hdr.Mode's sign or width
		if err := writeDocrootFile(home, target, tr, hdr.Size, mode); err != nil {
			return written, fmt.Errorf("write %s: %w", target, err)
		}
		written++
	}
	// tar stops at its end marker, which may precede padding and the gzip
	// trailer. Read through gzip EOF to validate the checksum and consume the
	// caller's stream before the worker exits and closes its stdin pipe.
	if n, err := io.Copy(io.Discard, io.LimitReader(gzr, maxDocrootPadding+1)); err != nil {
		return written, fmt.Errorf("finish archive gzip: %w", err)
	} else if n > maxDocrootPadding {
		return written, errors.New("archive padding exceeds 1 MiB")
	}
	return written, nil
}

// RelPath matches one archive entry name against a path expressed relative to
// the account root, and reports what the entry holds below it: "" for the
// path itself, the remainder for anything under it, and ok=false when the
// entry is out of scope entirely.
//
// The match is anchored at depth 0 or depth 1. Real cPanel backups wrap every
// entry in a "cpmove-USER/" component; some archives have no such root. Every
// caller has to agree on which, because the metadata half of a migration
// builds the plan the apply half then executes: a rootless archive that
// parses into a complete plan and then matches nothing on the way back out is
// how an account migrates with an empty document root while the panel is told
// it succeeded.
//
// The name is not cleaned first, on purpose. Cleaning cancels a traversal
// payload's "../" segments against the prefix that precedes them, so
// "prefix/../../etc/passwd" would stop looking like it is under prefix at all
// and would slip past as merely out of scope instead of reaching the caller's
// containment check.
func RelPath(name, want string) (string, bool) {
	if want == "" {
		// Nothing is relative to nothing: an empty prefix that matched
		// everything would extract the whole archive into one directory.
		return "", false
	}
	if rest, ok := relUnder(name, want); ok {
		return rest, true
	}
	// Strip the archive's own root component and try again, so a caller can
	// name "homedir/public_html" without knowing the source account's
	// username.
	if i := strings.IndexByte(name, '/'); i >= 0 {
		return relUnder(name[i+1:], want)
	}
	return "", false
}

// relUnder reports "" rather than the untouched name when the entry is out of
// scope. strings.CutPrefix hands back its input on a miss, and an exported
// matcher that returns a non-empty remainder alongside ok=false invites a
// caller to read the remainder without checking ok.
func relUnder(name, want string) (string, bool) {
	if name == want {
		return "", true
	}
	rest, ok := strings.CutPrefix(name, want+"/")
	if !ok {
		return "", false
	}
	return rest, true
}

// writeDocrootFile replaces one file through the tenant home handle. A new
// inode lets the dropped worker retry even when a previous extraction made
// the file read-only, applies the archive's bounded mode to existing files,
// and never truncates the old file before a complete body has been written.
func writeDocrootFile(home *os.Root, target string, r io.Reader, size int64, mode os.FileMode) (retErr error) {
	tmp := path.Join(path.Dir(target), ".phpanel-docroot-"+rand.Text())
	f, err := home.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create file: %w", err)
	}
	defer func() {
		if err := home.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
			retErr = errors.Join(retErr, fmt.Errorf("remove temporary file: %w", err))
		}
	}()
	if err := writeDocrootBody(f, r, size, mode); err != nil {
		return err
	}
	if err := home.Rename(tmp, target); err != nil {
		return fmt.Errorf("replace file: %w", err)
	}
	return nil
}

// Close before publishing: delayed write/close errors must fail the resource
// instead of reporting a partial extraction as successful.
func writeDocrootBody(f *os.File, r io.Reader, size int64, mode os.FileMode) (retErr error) {
	defer func() {
		if err := f.Close(); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("close file: %w", err))
		}
	}()
	if _, err := io.CopyN(f, r, size); err != nil {
		return fmt.Errorf("copy file body: %w", err)
	}
	if err := f.Chmod(mode); err != nil {
		return fmt.Errorf("set file mode: %w", err)
	}
	return nil
}
