package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"

	"offpatch/internal/store"
)

// An install mark records that an installer finished on disk but its result may
// not have reached the server yet. The server re-offers a target only while it
// is still mid-install (pending/…/downloading/downloaded/installing); once the
// agent reports "installed" it stops offering it. So if the machine is shut
// down (or the agent restarts) between the installer finishing and the report
// reaching the server, the server re-assigns the target and the agent would run
// the whole install again — the "deployment resumes from the first step" users
// saw on a mid-install reboot (DSSONE-23).
//
// With a mark, on the next cycle the agent re-reports the stored result instead
// of downloading and installing again. Marks are tiny JSON files in
// <state-dir>/installed; a stale one is harmless (it only re-reports a result
// for a package the inventory check would also confirm) and is swept on age.
type installMark struct {
	DeploymentID string `json:"deployment_id"`
	PackageID    string `json:"package_id"`
	SHA256       string `json:"sha256"` // the payload that was installed
	State        string `json:"state"`
	ExitCode     int    `json:"exit_code"`
	Detail       string `json:"detail"`
	At           string `json:"at"`
}

func markSafe(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '.':
			return r
		default:
			return '_'
		}
	}, s)
}

func (a *Agent) markPath(dep, pkg string) string {
	// markSafe is lossy (every disallowed byte, including '/' and '_', maps to
	// '_'), so the readable prefix alone can collide for crafted ids. A short
	// hash of the exact dep+pkg key makes the file name unique per pair.
	sum := sha256.Sum256([]byte(dep + "\x00" + pkg))
	name := markSafe(dep) + "__" + markSafe(pkg) + "-" + hex.EncodeToString(sum[:8]) + ".json"
	return filepath.Join(a.dir, "installed", name)
}

// writeInstallMark records a finished install (best effort: a write failure
// only means the install may run again after a crash, the old behaviour).
func (a *Agent) writeInstallMark(as store.Assignment, sha string, res Result) {
	dir := filepath.Join(a.dir, "installed")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		a.log.Warn("install mark dir", "err", err)
		return
	}
	b, _ := json.Marshal(installMark{DeploymentID: as.DeploymentID, PackageID: as.PackageID, SHA256: sha,
		State: res.State, ExitCode: res.ExitCode, Detail: res.Detail, At: time.Now().UTC().Format(time.RFC3339)})
	path := a.markPath(as.DeploymentID, as.PackageID)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		a.log.Warn("install mark write", "err", err)
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		a.log.Warn("install mark rename", "err", err)
	}
}

// readInstallMark returns the finished-install mark for this assignment when it
// matches the payload sha, else nil.
func (a *Agent) readInstallMark(as store.Assignment, sha string) *installMark {
	b, err := os.ReadFile(a.markPath(as.DeploymentID, as.PackageID))
	if err != nil {
		return nil
	}
	var m installMark
	if json.Unmarshal(b, &m) != nil || m.SHA256 != sha || m.DeploymentID != as.DeploymentID || m.PackageID != as.PackageID {
		return nil
	}
	return &m
}

func (a *Agent) clearInstallMark(as store.Assignment) {
	os.Remove(a.markPath(as.DeploymentID, as.PackageID))
}
