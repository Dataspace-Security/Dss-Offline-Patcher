package store

import "context"

// Files that no longer hold anything in use (DSSONE-18). A patch arrives in
// three copies: the bundle as received (received/<sha256>.pmb), its
// extraction in quarantine/ and, once approved, the verified repository
// object. Deleting a package removed only the last two, so the received
// bundle kept the patch on disk. These queries say which other copies can go;
// the server removes them (Server.FreeStorage).

// QuarantineCopy is the quarantine file of a published (approved or revoked)
// package. The repository holds a copy verified against the signed hash, so
// this one is redundant unless a quarantined package still publishes from it.
type QuarantineCopy struct {
	PackageID, Path, SHA256 string
	Size                    int64
}

// RedundantQuarantineCopies lists the quarantine files of approved and revoked
// packages that no package still in quarantine shares (two packages of one
// bundle may use the same payload file; the one waiting for approval copies
// it into the repository when approved).
func (s *Store) RedundantQuarantineCopies(ctx context.Context) ([]QuarantineCopy, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT package_id, quarantine_path, sha256, size FROM packages p
		WHERE state IN ('approved','revoked') AND quarantine_path != ''
		AND NOT EXISTS (SELECT 1 FROM packages q WHERE q.quarantine_path = p.quarantine_path AND q.state = 'quarantined')
		ORDER BY package_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []QuarantineCopy
	for rows.Next() {
		var c QuarantineCopy
		if err := rows.Scan(&c.PackageID, &c.Path, &c.SHA256, &c.Size); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// SpentBundle is a validated bundle whose packages were all deleted or
// rejected, at least one of them deleted: its received file holds nothing
// that can still be approved, deployed or rolled back.
type SpentBundle struct {
	BundleID, FileSHA256 string
	FileSize             int64
}

// SpentBundles lists validated bundles with at least one purged package and
// no package that is quarantined, approved or revoked. Bundles none of whose
// packages were ever deleted (all rejected, or none recorded) are left alone:
// only an operator's Delete starts removing a bundle's evidence.
func (s *Store) SpentBundles(ctx context.Context) ([]SpentBundle, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT bundle_id, file_sha256, file_size FROM bundles b
		WHERE state = 'validated' AND bundle_id != ''
		AND EXISTS (SELECT 1 FROM packages p WHERE p.bundle_id = b.bundle_id AND p.state = 'purged')
		AND NOT EXISTS (SELECT 1 FROM packages p WHERE p.bundle_id = b.bundle_id AND p.state NOT IN ('purged','rejected'))
		ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SpentBundle
	for rows.Next() {
		var b SpentBundle
		if err := rows.Scan(&b.BundleID, &b.FileSHA256, &b.FileSize); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}
