// Package upgrade is the server's one-click upgrade: a super admin asks for it
// in the console, pmserver (unprivileged, no internet) writes a request file,
// and a root helper started by systemd (offpatch-upgrade.path → .service, the
// same pmserver binary run as "pmserver upgrade-helper") fetches the release
// from GitHub, checks its Ed25519 signature against the release keys pinned
// below and the SHA-256 of every file, then re-runs install-ubuntu.sh from it.
// The installer keeps data, keys, certificates and pmserver.json, takes a
// verified backup first and puts the previous binaries back if it fails.
//
// The request is untrusted input to the root helper: it can only say "check"
// or "apply version X" (a version string, never a path, URL or command). The
// helper writes its status and log only into its own root-owned directory.
package upgrade

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"offpatch/internal/manifest"
)

const (
	// Repo is the GitHub repository releases come from.
	Repo = "Dataspace-Security/Dss-Offline-Patcher"
	// DefaultStateDir holds the helper's status, log and work files
	// (root:offpatch 2750; files 0640 so pmserver can read them).
	DefaultStateDir = "/var/lib/offpatch-upgrade"
	// RequestDir is the directory in the (root-owned) state directory that
	// pmserver writes requests to: owned by the server account, in a parent
	// it cannot change, so it can never be swapped for a link root follows.
	RequestDir  = "request"
	RequestFile = "request.json"
	StatusFile  = "status.json"
	LogFile     = "upgrade.log"
	// HelperFile is written by install-ubuntu.sh when it set the helper up;
	// without it the console says one-click upgrade is not available.
	HelperFile = "helper.json"

	ActionCheck = "check"
	ActionApply = "apply"

	StateChecking    = "checking"
	StateChecked     = "checked"
	StateDownloading = "downloading"
	StateVerifying   = "verifying"
	StateInstalling  = "installing"
	StateDone        = "done"
	StateFailed      = "failed"
	// StateAttention: installed, but a check after the install failed.
	StateAttention = "attention"

	CheckOK   = "ok"
	CheckWarn = "warn"
	CheckFail = "fail"

	maxRequest = 4 << 10
)

// releaseKeys are the public keys release SHA256SUMS files are signed with
// (scripts/release-sign). A release signed by any other key is refused. To
// rotate: add the new key here, ship a release signed with the old key, then
// sign with the new key and remove the old one in a later release.
var releaseKeys = []string{
	"D5Fe69w0uzC7FP0AzGyK90oeMY+EYYaDBQsAQCBPAS4=", // ed25519:6e9c06d02cfaffa3
}

// ReleaseKeys returns the pinned release public keys.
func ReleaseKeys() []ed25519.PublicKey {
	out := make([]ed25519.PublicKey, 0, len(releaseKeys))
	for _, k := range releaseKeys {
		pub, err := manifest.ParsePublic(k)
		if err != nil {
			panic("upgrade: bad pinned release key: " + err.Error())
		}
		out = append(out, pub)
	}
	return out
}

// Request is what pmserver asks the helper to do.
type Request struct {
	ID      string `json:"id"`
	Action  string `json:"action"`
	Version string `json:"version,omitempty"`
	By      string `json:"by"`
	At      string `json:"at"`
}

// Release is the newest published release, as the last check saw it.
type Release struct {
	Version     string `json:"version"`
	Tag         string `json:"tag,omitempty"` // the release's tag as published (v0.10.25)
	PublishedAt string `json:"published_at,omitempty"`
	URL         string `json:"url,omitempty"`
	Notes       string `json:"notes,omitempty"`
	// Signed: the release has a signature file (whether it verifies is only
	// known when it is downloaded).
	Signed bool `json:"signed"`
}

// Check is one verification of an upgrade: before installing (the new
// release's "pmserver preflight" on a copy of the database, disk, settings)
// or after it (version, services, the migrated database).
type Check struct {
	Phase  string `json:"phase"` // before | after
	Name   string `json:"name"`
	Result string `json:"result"` // ok | warn | fail
	Detail string `json:"detail,omitempty"`
}

// PreflightReport is what "pmserver preflight -json" prints.
type PreflightReport struct {
	Version string  `json:"version"`
	Checks  []Check `json:"checks"`
}

// Failed counts the checks that failed.
func Failed(cs []Check) int {
	n := 0
	for _, c := range cs {
		if c.Result == CheckFail {
			n++
		}
	}
	return n
}

// Status is the helper's last result (status.json).
type Status struct {
	RequestID  string   `json:"request_id"`
	Action     string   `json:"action"`
	State      string   `json:"state"`
	Message    string   `json:"message"`
	By         string   `json:"by,omitempty"`
	Current    string   `json:"current"` // version installed when the helper ran
	Target     string   `json:"target,omitempty"`
	Latest     *Release `json:"latest,omitempty"`
	Checks     []Check  `json:"checks,omitempty"`
	StartedAt  string   `json:"started_at"`
	UpdatedAt  string   `json:"updated_at"`
	FinishedAt string   `json:"finished_at,omitempty"`
}

// Running reports whether the helper is still working on the request.
func (s *Status) Running() bool {
	switch s.State {
	case StateChecking, StateDownloading, StateVerifying, StateInstalling:
		return true
	}
	return false
}

var (
	versionRE = regexp.MustCompile(`^[0-9]{1,6}(\.[0-9]{1,6}){1,3}$`)
	idRE      = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)
)

// ValidVersion: a plain release number (0.10.25), nothing else.
func ValidVersion(v string) bool { return versionRE.MatchString(v) }

// Newer reports whether release a is newer than b (dotted numbers; a version
// that is not a plain release number, e.g. "dev", is never newer and anything
// is newer than it).
func Newer(a, b string) bool {
	if !ValidVersion(a) {
		return false
	}
	if !ValidVersion(b) {
		return true
	}
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			return x > y
		}
	}
	return false
}

func (r *Request) validate() error {
	if !idRE.MatchString(r.ID) {
		return errors.New("request: bad id")
	}
	switch r.Action {
	case ActionCheck:
		if r.Version != "" {
			return errors.New("request: check takes no version")
		}
	case ActionApply:
		if !ValidVersion(r.Version) {
			return errors.New("request: version must be a release number such as 0.10.25")
		}
	default:
		return errors.New("request: action must be check or apply")
	}
	if len(r.By) > 256 || strings.ContainsAny(r.By, "\r\n") {
		return errors.New("request: bad requester")
	}
	return nil
}

// ReadRequest reads a request file. The helper runs as root and the file is
// in a directory the server account owns, so it must be a plain file (not a
// symlink to something root can read) of a small size.
func ReadRequest(path string) (*Request, error) {
	b, err := readSmallRegular(path, maxRequest)
	if err != nil {
		return nil, err
	}
	var r Request
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return nil, errors.New("request: not valid JSON")
	}
	if err := r.validate(); err != nil {
		return nil, err
	}
	return &r, nil
}

// WriteRequest writes a request atomically (pmserver side).
func WriteRequest(dir string, r Request) error {
	if err := r.validate(); err != nil {
		return err
	}
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return writeAtomic(dir, RequestFile, b, 0o640)
}

// ReadStatus reads the helper's status; (nil, nil) when there is none yet.
func ReadStatus(stateDir string) (*Status, error) {
	b, err := readSmallRegular(filepath.Join(stateDir, StatusFile), 1<<20)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var s Status
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("reading upgrade status: %w", err)
	}
	return &s, nil
}

// ReadLogTail returns the last max bytes of the upgrade log, without the
// installer's terminal colour codes.
func ReadLogTail(stateDir string, max int64) (string, error) {
	f, err := os.Open(filepath.Join(stateDir, LogFile))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return "", errors.New("upgrade log is not a regular file")
	}
	off := st.Size() - max
	if off < 0 {
		off = 0
	}
	buf := make([]byte, st.Size()-off)
	n, _ := f.ReadAt(buf, off)
	s := string(buf[:n])
	if off > 0 {
		if i := strings.IndexByte(s, '\n'); i >= 0 {
			s = s[i+1:]
		}
	}
	return ansiRE.ReplaceAllString(s, ""), nil
}

var ansiRE = regexp.MustCompile("\x1b\\[[0-9;]*[A-Za-z]")

// Available reports whether install-ubuntu.sh set the helper up.
func Available(stateDir string) bool {
	st, err := os.Stat(filepath.Join(stateDir, HelperFile))
	return err == nil && st.Mode().IsRegular()
}

func readSmallRegular(path string, max int64) ([]byte, error) {
	lst, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !lst.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", filepath.Base(path))
	}
	if lst.Size() > max {
		return nil, fmt.Errorf("%s: too large", filepath.Base(path))
	}
	f, err := openNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || !os.SameFile(lst, st) {
		return nil, fmt.Errorf("%s: changed while being read", filepath.Base(path))
	}
	b := make([]byte, max+1)
	n, _ := readFull(f, b)
	if int64(n) > max {
		return nil, fmt.Errorf("%s: too large", filepath.Base(path))
	}
	return b[:n], nil
}

func readFull(f *os.File, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		m, err := f.Read(b[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// writeAtomic writes dir/name through a fresh temporary file (O_EXCL, so a
// planted symlink is never followed) and a rename.
func writeAtomic(dir, name string, b []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(dir, "."+name+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, name))
}
