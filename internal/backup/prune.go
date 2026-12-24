package backup

import (
	"os"
	"path/filepath"
	"sort"
	"time"
)

// BackupDir is one backup directory found directly under a root.
type BackupDir struct {
	Path      string
	CreatedAt time.Time
}

// ListBackups returns the backup directories directly under root (those that
// hold a backup.json), newest first by the manifest's CreatedAt (falling back
// to the directory's modification time). It does not verify them.
func ListBackups(root string) ([]BackupDir, error) {
	ents, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	var out []BackupDir
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		dir := filepath.Join(root, e.Name())
		if _, err := os.Stat(filepath.Join(dir, "backup.json")); err != nil {
			continue // not a backup directory
		}
		b := BackupDir{Path: dir}
		if m, err := readManifest(dir); err == nil {
			b.CreatedAt, _ = time.Parse(time.RFC3339, m.CreatedAt)
		}
		if b.CreatedAt.IsZero() {
			if fi, err := e.Info(); err == nil {
				b.CreatedAt = fi.ModTime()
			}
		}
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

// Prune keeps the newest keep backups under root and removes older ones. It
// never removes a backup unless a strictly newer backup verifies (signature +
// encrypted parts) under vo, so a run of failed or corrupt backups can never
// delete the last good restore point. keep < 1 is treated as 1 (the newest
// backup is always kept). Returns the directories removed.
//
// Verification is lazy and newest-first: in the common case (the newest backup
// is good) it hashes only that one backup, not every kept one, so a daily prune
// does not re-hash the whole backup set.
func Prune(root string, keep int, vo VerifyOptions) ([]string, error) {
	if keep < 1 {
		keep = 1
	}
	all, err := ListBackups(root)
	if err != nil {
		return nil, err
	}
	if len(all) <= keep {
		return nil, nil
	}
	// The newest backup that verifies; everything older than it may be removed.
	verifiedIdx := -1
	for i := range all {
		if _, err := Verify(all[i].Path, vo); err == nil {
			verifiedIdx = i
			break
		}
	}
	if verifiedIdx < 0 {
		return nil, nil // nothing verifies: keep everything, delete nothing
	}
	var removed []string
	for i := keep; i < len(all); i++ {
		if i <= verifiedIdx {
			continue // newer than (or is) the verified restore point: keep it
		}
		if err := os.RemoveAll(all[i].Path); err != nil {
			return removed, err
		}
		removed = append(removed, all[i].Path)
	}
	return removed, nil
}
