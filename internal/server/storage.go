package server

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"offpatch/internal/store"
)

// FreeStorage removes stored copies that hold nothing still in use
// (DSSONE-18: deleting a patch must free its space):
//
//   - the quarantine copy of an approved or revoked package, once the
//     repository holds its published copy (same size; it was verified against
//     the signed SHA-256 when published) and no package waiting for approval
//     shares the file;
//   - the received bundle (received/<sha256>.pmb) once every package it
//     brought has been deleted or rejected, at least one deleted. Its
//     validation checks, signed manifest and SHA-256 stay in the database and
//     the audit log ("bundle.evidence_removed").
//
// It runs at startup (space held before this release), after an approval and
// after a delete. Failures are logged and retried at the next run.
func (s *Server) FreeStorage(ctx context.Context, actor string) {
	s.storageMu.Lock()
	defer s.storageMu.Unlock()
	var files int
	var freed int64
	quarantine := filepath.Join(s.cfg.DataDir, "quarantine")
	copies, err := s.store.RedundantQuarantineCopies(ctx)
	if err != nil {
		s.log.Warn("free storage: listing quarantine copies failed", "err", err)
	}
	for _, c := range copies {
		if !within(quarantine, c.Path) {
			continue
		}
		fi, err := os.Lstat(c.Path)
		if err != nil || !fi.Mode().IsRegular() {
			continue // already removed
		}
		rp, err := s.repo.Path(c.SHA256)
		if err != nil {
			continue
		}
		if pub, err := os.Stat(rp); err != nil || pub.Size() != c.Size {
			// The published copy is missing or wrong: keep this one, it is the
			// only way to publish again.
			s.log.Warn("free storage: repository copy missing or wrong size; quarantine copy kept", "package_id", c.PackageID, "sha256", c.SHA256)
			continue
		}
		if err := removeFile(c.Path); err != nil {
			s.log.Warn("free storage: removing quarantine copy failed", "package_id", c.PackageID, "err", err)
			continue
		}
		files++
		freed += fi.Size()
	}
	bundles, err := s.store.SpentBundles(ctx)
	if err != nil {
		s.log.Warn("free storage: listing deleted bundles failed", "err", err)
	}
	received := filepath.Join(s.cfg.DataDir, "received")
	for _, b := range bundles {
		if len(b.FileSHA256) != 64 || strings.ContainsAny(b.FileSHA256, `/\.`) {
			continue
		}
		p := filepath.Join(received, b.FileSHA256+".pmb")
		fi, err := os.Lstat(p)
		if err != nil || !fi.Mode().IsRegular() {
			continue // already removed
		}
		// Audited before the file goes: an evidence file never disappears
		// without a record (a failed removal is retried, and audited again).
		if err := s.store.Audit(ctx, store.Ev{Actor: actor, Action: "bundle.evidence_removed", ObjectType: "bundle", ObjectID: b.BundleID,
			Details: map[string]any{"file_sha256": b.FileSHA256, "file_size": fi.Size(), "reason": "every package from this bundle was deleted or rejected"}}); err != nil {
			s.log.Warn("free storage: audit failed; received bundle kept", "bundle_id", b.BundleID, "err", err)
			continue
		}
		if err := removeFile(p); err != nil {
			s.log.Warn("free storage: removing received bundle failed", "bundle_id", b.BundleID, "err", err)
			continue
		}
		files++
		freed += fi.Size()
	}
	if files > 0 {
		s.log.Info("freed storage", slog.Int("files", files), slog.Int64("bytes", freed), slog.String("actor", actor))
	}
}

// removeFile deletes a stored file. Stored files are read-only, which
// Windows refuses to delete.
func removeFile(p string) error {
	if runtime.GOOS == "windows" {
		os.Chmod(p, 0o640)
	}
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// within reports whether p lies inside dir (a path from the database is
// never trusted to stay inside the data directory).
func within(dir, p string) bool {
	rel, err := filepath.Rel(dir, p)
	return err == nil && rel != "." && !filepath.IsAbs(rel) && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
