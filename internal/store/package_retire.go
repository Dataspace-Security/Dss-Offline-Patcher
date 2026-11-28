package store

import (
	"context"
	"strings"
)

// Old patches (DSSONE-18). An approved package is "old" once another
// approved package replaces it: a Windows update whose KB a newer approved
// update supersedes, or an app version with a newer approved version of the
// same product (identity, the grouping the needs view uses). Its
// SupersededBy names the replacement. Old and revoked packages may be
// deleted (PurgePackage) to free disk space.

// approvedPackages loads every approved package (no approvals: only the
// fields replacements needs).
func approvedPackages(ctx context.Context, q querier) ([]Package, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+packageCols+` FROM packages WHERE state='approved'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Package
	for rows.Next() {
		p, err := scanPackage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// replacements maps the id of each approved package that another approved
// package replaces to that package's id. The replacement must serve the
// same machines (sameTargets: architecture, OS and build range): a newer
// arm64 update superseding the same KB does not replace the x64 one.
func replacements(approved []Package) map[string]string {
	// Candidates first, by the superseded KB (updates) or the product
	// (apps), so only those are compared with each package.
	byKB := map[string][]Package{}
	byApp := map[string][]Package{}
	for _, n := range approved {
		if n.Kind == "msu" {
			for _, k := range n.Supersedes {
				byKB[strings.ToUpper(k)] = append(byKB[strings.ToUpper(k)], n)
			}
			continue
		}
		byApp[identity(n)] = append(byApp[identity(n)], n)
	}
	out := map[string]string{}
	for _, p := range approved {
		cands := byApp[identity(p)]
		if p.Kind == "msu" {
			cands = byKB[strings.ToUpper(p.KB)]
		}
		for _, n := range cands {
			if n.PackageID != p.PackageID && sameTargets(p, n) && replaces(n, p) {
				out[p.PackageID] = n.PackageID
				break
			}
		}
	}
	return out
}

// replaces: package n replaces package p. Windows updates: n's supersedes
// list names p's KB. Apps: same product (identity) and a newer version.
func replaces(n, p Package) bool {
	if p.Kind == "msu" {
		if n.Kind != "msu" || p.KB == "" || strings.EqualFold(n.KB, p.KB) {
			return false
		}
		for _, k := range n.Supersedes {
			if strings.EqualFold(k, p.KB) {
				return true
			}
		}
		return false
	}
	return n.Kind != "msu" && identity(n) == identity(p) && n.Version != "" && n.Version != p.Version && VersionAtLeast(n.Version, p.Version)
}

// sameTargets: n is for the machines p is for: the same OS, the same
// architecture ("any" covers every one), and a build range covering p's.
func sameTargets(p, n Package) bool {
	a, b := p.Applicability, n.Applicability
	if !strings.EqualFold(a.OS, b.OS) {
		return false
	}
	if !strings.EqualFold(a.Arch, b.Arch) && !strings.EqualFold(b.Arch, "any") {
		return false
	}
	if b.MinBuild > 0 && (a.MinBuild == 0 || a.MinBuild < b.MinBuild) {
		return false
	}
	if b.MaxBuild > 0 && (a.MaxBuild == 0 || a.MaxBuild > b.MaxBuild) {
		return false
	}
	return true
}

// fillReplacedBy sets SupersededBy on the approved packages in ps that a
// newer approved package replaces.
func fillReplacedBy(ctx context.Context, q querier, ps []Package) error {
	approved, err := approvedPackages(ctx, q)
	if err != nil {
		return err
	}
	by := replacements(approved)
	for i := range ps {
		if ps[i].State == "approved" {
			ps[i].SupersededBy = by[ps[i].PackageID]
		}
	}
	return nil
}

// prerequisiteOf is an approved package that lists kb as a prerequisite
// ("" when none): a checkpoint or servicing stack update still needed.
func prerequisiteOf(approved []Package, kb string) string {
	if kb == "" {
		return ""
	}
	for _, p := range approved {
		for _, pr := range p.Prerequisites {
			if strings.EqualFold(pr, kb) {
				return p.PackageID
			}
		}
	}
	return ""
}
