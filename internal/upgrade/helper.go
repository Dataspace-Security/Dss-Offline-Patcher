package upgrade

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"offpatch/internal/manifest"
)

const (
	maxSums      = 64 << 10
	maxSig       = 4 << 10
	maxTarball   = 1 << 30
	maxUnpacked  = 2 << 30
	maxAPI       = 1 << 20
	maxNotes     = 4000
	installLimit = 75 * time.Minute
)

// Helper is the root side of the upgrade (pmserver upgrade-helper).
type Helper struct {
	HTTP *http.Client
	// API is the GitHub API base of the repository
	// (https://api.github.com/repos/<Repo>); Download the release download
	// base (https://github.com/<Repo>/releases/download).
	API, Download string
	StateDir      string
	RequestPath   string
	Current       string // the installed release (server.Version)
	Arch          string // linux/<Arch> tarball; default runtime.GOARCH
	Keys          []ed25519.PublicKey
	// Install runs the installer in the unpacked release directory; default
	// "bash install-ubuntu.sh" (re-runs keep the role and all settings).
	Install func(ctx context.Context, dir string, log io.Writer) error
	Now     func() time.Time

	// ConfigPath is the server's pmserver.json (for the preflight checks).
	ConfigPath string
	// InstalledBin is the installed pmserver (this program, before the
	// installer replaces it).
	InstalledBin string
	// Preflight runs "<bin> preflight" (phase before: the new release's
	// binary; after: the installed one) and returns its report.
	Preflight func(ctx context.Context, bin, phase string, log io.Writer) (*PreflightReport, error)
	// ActiveUnits lists the offpatch systemd units that are running (not the
	// one-shot jobs); UnitActive reports whether one is running.
	ActiveUnits func(ctx context.Context) ([]string, error)
	UnitActive  func(ctx context.Context, unit string) bool
	// InstalledVersion runs "<InstalledBin> version".
	InstalledVersion func(ctx context.Context) (string, error)
	// UnitWait: how long units get to come back after the install.
	UnitWait time.Duration
	// RunAs: the server account the checks (pmserver preflight) run as, so
	// root never parses files that account controls (its database, PKI).
	RunAs string
}

// runLimit bounds a whole request (download, checks, install, checks) well
// inside offpatch-upgrade.service's TimeoutStartSec (150 min), so the helper
// always ends itself, lets the installer roll back and writes its status.
const runLimit = 120 * time.Minute

// transientUnits are one-shot jobs (timers and path units start them): not
// expected to be running after the install.
var transientUnits = map[string]bool{
	"offpatch-upgrade.service": true, "offpatch-acquire.service": true, "offpatch-acquire-requests.service": true,
	"offpatch-backup.service": true, "offpatch-backup-failed.service": true,
}

// NewHelper returns a helper for the real repository and pinned keys.
func NewHelper(requestPath, stateDir, configPath, current string) *Helper {
	bin, _ := os.Executable()
	if r, err := filepath.EvalSymlinks(bin); err == nil {
		bin = r
	}
	return &Helper{
		ConfigPath:   configPath,
		InstalledBin: bin,
		HTTP:         &http.Client{Timeout: 30 * time.Minute, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, TLSHandshakeTimeout: 30 * time.Second, ResponseHeaderTimeout: 60 * time.Second}},
		API:          "https://api.github.com/repos/" + Repo,
		Download:     "https://github.com/" + Repo + "/releases/download",
		StateDir:     stateDir,
		RequestPath:  requestPath,
		Current:      current,
		Keys:         ReleaseKeys(),
	}
}

// Run handles the pending request, if any. A request already handled (same
// id as the last status) is ignored, so a spurious path-unit trigger is
// harmless.
func (h *Helper) Run(ctx context.Context) error {
	if h.Now == nil {
		h.Now = time.Now
	}
	if h.Arch == "" {
		h.Arch = runtime.GOARCH
	}
	if h.Install == nil {
		h.Install = runInstaller
	}
	if h.Preflight == nil {
		h.Preflight = h.runPreflight
	}
	if h.ActiveUnits == nil {
		h.ActiveUnits = activeUnits
	}
	if h.UnitActive == nil {
		h.UnitActive = unitActive
	}
	if h.InstalledVersion == nil {
		h.InstalledVersion = func(ctx context.Context) (string, error) {
			out, err := exec.CommandContext(ctx, h.InstalledBin, "version").Output()
			return strings.TrimSpace(string(out)), err
		}
	}
	if h.UnitWait == 0 {
		h.UnitWait = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, runLimit)
	defer cancel()
	req, err := ReadRequest(h.RequestPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	prev, _ := ReadStatus(h.StateDir)
	if err != nil {
		// A broken request still gets an answer, so the console does not
		// wait for ever; it cannot be matched to an id, so none is set.
		h.write(&Status{Action: "", State: StateFailed, Message: err.Error(), Current: h.Current, StartedAt: h.stamp(), FinishedAt: h.stamp(), Latest: latestOf(prev)})
		return err
	}
	if prev != nil && prev.RequestID == req.ID {
		return nil
	}
	st := &Status{RequestID: req.ID, Action: req.Action, By: req.By, Current: h.Current, Target: req.Version, StartedAt: h.stamp(), Latest: latestOf(prev)}
	switch req.Action {
	case ActionCheck:
		err = h.check(ctx, st)
	case ActionApply:
		err = h.apply(ctx, st, req.Version)
	}
	st.FinishedAt = h.stamp()
	if err != nil {
		st.State, st.Message = StateFailed, err.Error()
	}
	h.write(st)
	return err
}

func latestOf(s *Status) *Release {
	if s == nil {
		return nil
	}
	return s.Latest
}

func (h *Helper) stamp() string { return h.Now().UTC().Format(time.RFC3339) }

func (h *Helper) write(st *Status) {
	st.UpdatedAt = h.stamp()
	b, _ := json.MarshalIndent(st, "", "  ")
	if err := writeAtomic(h.StateDir, StatusFile, b, 0o640); err != nil {
		fmt.Fprintln(os.Stderr, "upgrade: writing status:", err)
	}
}

func (h *Helper) progress(st *Status, state, msg string) {
	st.State, st.Message = state, msg
	h.write(st)
}

type ghRelease struct {
	TagName     string `json:"tag_name"`
	HTMLURL     string `json:"html_url"`
	PublishedAt string `json:"published_at"`
	Body        string `json:"body"`
	Draft       bool   `json:"draft"`
	Prerelease  bool   `json:"prerelease"`
	Assets      []struct {
		Name string `json:"name"`
	} `json:"assets"`
}

func (h *Helper) check(ctx context.Context, st *Status) error {
	h.progress(st, StateChecking, "asking GitHub for the newest release")
	b, err := h.get(ctx, h.API+"/releases/latest", maxAPI, "application/vnd.github+json")
	if err != nil {
		return fmt.Errorf("checking for a new release: %w", err)
	}
	var r ghRelease
	if err := json.Unmarshal(b, &r); err != nil {
		return errors.New("checking for a new release: GitHub's answer is not valid JSON")
	}
	v := strings.TrimPrefix(r.TagName, "v")
	if !ValidVersion(v) || r.Draft || r.Prerelease {
		return fmt.Errorf("the newest release has an unexpected tag %q", r.TagName)
	}
	rel := &Release{Version: v, Tag: r.TagName, PublishedAt: r.PublishedAt, Notes: truncate(r.Body, maxNotes)}
	if strings.HasPrefix(r.HTMLURL, "https://github.com/"+Repo+"/") {
		rel.URL = r.HTMLURL
	}
	for _, a := range r.Assets {
		if a.Name == sumsName(v)+".sig" {
			rel.Signed = true
		}
	}
	st.Latest = rel
	switch {
	case !Newer(v, h.Current):
		st.State, st.Message = StateChecked, "up to date: "+h.Current+" is the newest release"
	case !rel.Signed:
		st.State, st.Message = StateChecked, v+" is available but is not signed: it cannot be installed from the console (install it with install-ubuntu.sh)"
	default:
		st.State, st.Message = StateChecked, v+" is available (installed: "+h.Current+")"
	}
	return nil
}

func sumsName(v string) string { return "offpatch-" + v + ".SHA256SUMS" }

func (h *Helper) apply(ctx context.Context, st *Status, v string) (err error) {
	if !Newer(v, h.Current) {
		return fmt.Errorf("%s is not newer than the installed %s (downgrades are not done from the console)", v, h.Current)
	}
	work := filepath.Join(h.StateDir, "work")
	if err := os.RemoveAll(work); err != nil {
		return err
	}
	if err := os.Mkdir(work, 0o700); err != nil {
		return err
	}
	defer os.RemoveAll(work)
	logf, err := os.OpenFile(filepath.Join(h.StateDir, LogFile), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	defer logf.Close()
	logw := io.Writer(logf)
	say := func(f string, a ...any) { fmt.Fprintf(logw, "==> "+f+"\n", a...) }
	defer func() {
		if err != nil {
			say("upgrade to %s FAILED: %v", v, err)
		}
	}()
	say("upgrade %s → %s requested by %s", h.Current, v, st.By)

	tarName := fmt.Sprintf("offpatch-%s-linux-%s.tar.gz", v, h.Arch)
	tag := "v" + v
	if st.Latest != nil && st.Latest.Version == v && st.Latest.Tag != "" {
		tag = st.Latest.Tag // as published (with or without the "v")
	}
	base := h.Download + "/" + tag + "/"
	h.progress(st, StateDownloading, "downloading "+tarName)
	sums, err := h.get(ctx, base+sumsName(v), maxSums, "")
	if err != nil {
		return fmt.Errorf("downloading %s: %w", sumsName(v), err)
	}
	sig, err := h.get(ctx, base+sumsName(v)+".sig", maxSig, "")
	if err != nil {
		return fmt.Errorf("downloading the release signature (%s.sig): %w", sumsName(v), err)
	}
	h.progress(st, StateVerifying, "checking the release signature")
	keyID, err := verifySums(h.Keys, sums, sig)
	if err != nil {
		return err
	}
	say("release signature verified (%s)", keyID)
	want, err := sumFor(sums, tarName)
	if err != nil {
		return err
	}
	h.progress(st, StateDownloading, "downloading "+tarName)
	tgz := filepath.Join(work, tarName)
	got, n, err := h.download(ctx, base+tarName, tgz)
	if err != nil {
		return fmt.Errorf("downloading %s: %w", tarName, err)
	}
	h.progress(st, StateVerifying, "checking "+tarName)
	if got != want {
		return fmt.Errorf("%s failed its SHA-256 check (got %s, the signed SHA256SUMS says %s): nothing was installed", tarName, got, want)
	}
	say("%s: %d bytes, SHA-256 %s matches the signed SHA256SUMS", tarName, n, got)
	top := strings.TrimSuffix(tarName, ".tar.gz")
	if err := unpack(tgz, work, top); err != nil {
		return fmt.Errorf("unpacking %s: %w", tarName, err)
	}
	os.Remove(tgz)
	dir := filepath.Join(work, top)
	if b, err := os.ReadFile(filepath.Join(dir, "VERSION")); err != nil || strings.TrimSpace(string(b)) != v {
		return fmt.Errorf("%s does not contain release %s (VERSION file)", tarName, v)
	}

	// Before anything is installed: the new release's own pmserver checks
	// this server's settings, certificates and disk, and migrates and checks
	// a copy of the database (integrity, audit chain, the console's reads).
	h.progress(st, StateVerifying, "checking "+v+" against this server's data: migrations on a copy of the database, integrity, audit chain, settings, disk")
	say("checks before installing (run by %s's pmserver on a copy of the database)", v)
	rep, err := h.Preflight(ctx, filepath.Join(dir, "bin", "linux-"+h.Arch, "pmserver"), "before", logw)
	if err != nil {
		return fmt.Errorf("the checks of %s did not run (%v): nothing was changed", v, err)
	}
	st.Checks = rep.Checks
	logChecks(logw, rep.Checks)
	if rep.Version != v {
		return fmt.Errorf("the release's pmserver reports version %q, not %s: nothing was changed", rep.Version, v)
	}
	if n := Failed(rep.Checks); n > 0 {
		return fmt.Errorf("%d check(s) failed before installing (%s): nothing was changed", n, failedNames(rep.Checks))
	}
	units, err := h.ActiveUnits(ctx)
	if err != nil {
		say("could not list the running offpatch services (%v): they are not compared after the install", err)
	}

	h.progress(st, StateInstalling, "installing "+v+": backup, binaries, restart (the console is unavailable for a minute)")
	say("running install-ubuntu.sh from %s (role, keys, certificates, settings and data are kept)", top)
	ictx, cancel := context.WithTimeout(ctx, installLimit)
	defer cancel()
	if ierr := h.Install(ictx, dir, logw); ierr != nil {
		// The installer puts the previous binaries back only if it fails
		// before the new server started: say what is actually installed.
		got, verr := h.InstalledVersion(ctx)
		switch {
		case verr == nil && got == v:
			after := h.afterChecks(ctx, v, units, logw)
			st.Checks = append(st.Checks, after...)
			logChecks(logw, after)
			say("the installer reported an error after %s was installed: %v", v, ierr)
			st.State = StateAttention
			st.Message = fmt.Sprintf("%s is installed and running, but the installer reported an error (%v) after the server restarted: see the log and runbook 06 (failed update recovery)", v, ierr)
			return nil
		case verr == nil && got == h.Current:
			return fmt.Errorf("the installer failed (%v): the previous version %s is still installed; see the upgrade log", ierr, h.Current)
		default:
			return fmt.Errorf("the installer failed (%v) and the installed version could not be confirmed (%q, %v): check the server now (sudo ./install-ubuntu.sh --status) and the upgrade log", ierr, got, verr)
		}
	}

	// After: the installed version, the services that were running, and the
	// same database checks on the migrated live data.
	h.progress(st, StateVerifying, "checking the installed "+v+": version, services, database")
	say("checks after installing")
	after := h.afterChecks(ctx, v, units, logw)
	st.Checks = append(st.Checks, after...)
	logChecks(logw, after)
	if n := Failed(after); n > 0 {
		say("upgrade to %s installed, but %d check(s) failed afterwards", v, n)
		st.State = StateAttention
		st.Message = fmt.Sprintf("upgraded from %s to %s, but %d check(s) failed after the install (%s): see the checks and the log, and runbook 06 (failed update recovery)", h.Current, v, n, failedNames(after))
		return nil
	}
	say("upgrade to %s finished; all checks passed", v)
	st.State, st.Message = StateDone, "upgraded from "+h.Current+" to "+v+"; all checks passed"
	return nil
}

func (h *Helper) afterChecks(ctx context.Context, v string, units []string, logw io.Writer) []Check {
	var cs []Check
	add := func(name, result, detail string) {
		cs = append(cs, Check{Phase: "after", Name: name, Result: result, Detail: detail})
	}
	switch got, err := h.InstalledVersion(ctx); {
	case err != nil:
		add("Installed version", CheckFail, "pmserver version: "+err.Error())
	case got != v:
		add("Installed version", CheckFail, "installed pmserver reports "+got+", expected "+v)
	default:
		add("Installed version", CheckOK, "pmserver "+got)
	}
	if units != nil {
		var down []string
		deadline := time.Now().Add(h.UnitWait)
		for _, u := range units {
			for !h.UnitActive(ctx, u) {
				if time.Now().After(deadline) || ctx.Err() != nil {
					down = append(down, u)
					break
				}
				time.Sleep(2 * time.Second)
			}
		}
		if len(down) > 0 {
			add("Services", CheckFail, "not running again: "+strings.Join(down, ", ")+" (journalctl -u <unit>)")
		} else {
			add("Services", CheckOK, fmt.Sprintf("%d running again: %s", len(units), strings.Join(units, ", ")))
		}
	}
	rep, err := h.Preflight(ctx, h.InstalledBin, "after", logw)
	if err != nil {
		add("Database checks", CheckFail, "did not run: "+err.Error())
		return cs
	}
	return append(cs, rep.Checks...)
}

func failedNames(cs []Check) string {
	var n []string
	for _, c := range cs {
		if c.Result == CheckFail {
			n = append(n, c.Name)
		}
	}
	return strings.Join(n, ", ")
}

func logChecks(w io.Writer, cs []Check) {
	for _, c := range cs {
		fmt.Fprintf(w, "    %-4s %s: %s\n", c.Result, c.Name, c.Detail)
	}
}

// runPreflight runs "<bin> preflight" with this server's config; the
// database copy goes into the helper's root-only work directory.
//
// It runs as the server account (RunAs): the files it reads (database, PKI)
// belong to that account, and root must not parse them. The new release's
// binary is copied where that account can run it (the state directory is
// root:offpatch 2750); the database copy goes into a directory that account
// owns, removed afterwards.
func (h *Helper) runPreflight(ctx context.Context, bin, phase string, log io.Writer) (*PreflightReport, error) {
	work := filepath.Join(h.StateDir, "preflight-"+phase)
	if err := os.RemoveAll(work); err != nil {
		return nil, err
	}
	if err := os.Mkdir(work, 0o700); err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)
	if err := chownTo(work, h.RunAs); err != nil {
		return nil, err
	}
	if phase == "before" {
		cp := filepath.Join(h.StateDir, "preflight-bin")
		if err := copyFile(bin, cp, 0o750); err != nil {
			return nil, err
		}
		defer os.Remove(cp)
		if err := chgrpTo(cp, h.RunAs); err != nil {
			return nil, err
		}
		bin = cp
	}
	args := []string{"preflight", "-config", h.ConfigPath, "-work", filepath.Join(work, "db"), "-json", "-phase", phase}
	if h.InstalledBin != "" {
		args = append(args, "-bin-dir", filepath.Dir(h.InstalledBin))
	}
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = work
	cmd.Stdout, cmd.Stderr = &out, log
	if err := runAs(cmd, h.RunAs); err != nil {
		return nil, fmt.Errorf("running the checks as %s: %w", h.RunAs, err)
	}
	runErr := cmd.Run() // exit 2 = a check failed: the report still says which
	var rep PreflightReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil || len(rep.Checks) == 0 {
		if runErr != nil {
			return nil, runErr
		}
		return nil, errors.New("no report from pmserver preflight")
	}
	return &rep, nil
}

func activeUnits(ctx context.Context) ([]string, error) {
	out, err := exec.CommandContext(ctx, "systemctl", "list-units", "offpatch-*", "--state=active", "--plain", "--no-legend", "--type=service,timer,path").Output()
	if err != nil {
		return nil, err
	}
	units := []string{}
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Fields(l)
		if len(f) == 0 || transientUnits[f[0]] {
			continue
		}
		units = append(units, f[0])
	}
	return units, nil
}

func unitActive(ctx context.Context, unit string) bool {
	return exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", unit).Run() == nil
}

// verifySums checks the detached signature (base64, as scripts/release-sign
// writes it) over the exact SHA256SUMS bytes with any pinned key.
func verifySums(keys []ed25519.PublicKey, sums, sig []byte) (string, error) {
	for _, k := range keys {
		if manifest.Verify(k, sums, string(sig)) == nil {
			return manifest.KeyID(k), nil
		}
	}
	return "", errors.New("the release signature does not verify with this server's pinned release key: nothing was downloaded further or installed")
}

func sumFor(sums []byte, name string) (string, error) {
	sc := bufio.NewScanner(bytes.NewReader(sums))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == name && len(f[0]) == 64 {
			if _, err := hex.DecodeString(f[0]); err == nil {
				return strings.ToLower(f[0]), nil
			}
		}
	}
	return "", fmt.Errorf("the signed SHA256SUMS has no entry for %s (no build for this CPU?)", name)
}

func (h *Helper) get(ctx context.Context, url string, max int64, accept string) ([]byte, error) {
	resp, err := h.do(ctx, url, accept)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, errors.New("answer too large")
	}
	return b, nil
}

func (h *Helper) download(ctx context.Context, url, dst string) (string, int64, error) {
	resp, err := h.do(ctx, url, "")
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	sum := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, sum), io.LimitReader(resp.Body, maxTarball+1))
	if err != nil {
		return "", 0, err
	}
	if n > maxTarball {
		return "", 0, errors.New("file too large")
	}
	return hex.EncodeToString(sum.Sum(nil)), n, f.Close()
}

// do GETs url, retrying transient failures (network errors, 429, 5xx) up to
// 4 times with a growing pause.
func (h *Helper) do(ctx context.Context, url, accept string) (*http.Response, error) {
	var last error
	for attempt := 1; attempt <= 4; attempt++ {
		if attempt > 1 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(attempt*attempt) * 2 * time.Second):
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "offpatch-upgrade")
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		resp, err := h.HTTP.Do(req)
		if err != nil {
			last = err
			continue
		}
		switch {
		case resp.StatusCode == http.StatusOK:
			return resp, nil
		case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 || resp.StatusCode == http.StatusForbidden && resp.Header.Get("X-RateLimit-Remaining") == "0":
			resp.Body.Close()
			last = fmt.Errorf("HTTP %d from %s", resp.StatusCode, resp.Request.URL.Host)
			if resp.StatusCode != http.StatusForbidden {
				continue
			}
			return nil, fmt.Errorf("GitHub's rate limit for this address is used up; try again in an hour (%w)", last)
		default:
			resp.Body.Close()
			if resp.StatusCode == http.StatusNotFound {
				return nil, errors.New("not found (HTTP 404)")
			}
			return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
	}
	return nil, fmt.Errorf("gave up after 4 attempts: %w (check this server's internet access or proxy: HTTPS_PROXY in /etc/offpatch/upgrade.env)", last)
}

// unpack extracts a release tarball into dst. Every entry must be a directory
// or regular file under top/; links, devices, absolute paths and ".." are
// refused.
func unpack(tgz, dst, top string) error {
	root, err := filepath.Abs(dst)
	if err != nil {
		return err
	}
	f, err := os.Open(tgz)
	if err != nil {
		return err
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	tr := tar.NewReader(zr)
	var total int64
	for {
		hd, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		name := path.Clean(strings.TrimPrefix(hd.Name, "./"))
		if name == "." {
			continue
		}
		if path.IsAbs(name) || name == ".." || strings.HasPrefix(name, "../") || (name != top && !strings.HasPrefix(name, top+"/")) {
			return fmt.Errorf("unexpected path %q in the release", hd.Name)
		}
		// Zip Slip: whatever the checks above let through, the target must
		// be inside dst.
		rel := filepath.FromSlash(name)
		if !filepath.IsLocal(rel) {
			return fmt.Errorf("unexpected path %q in the release", hd.Name)
		}
		p := filepath.Join(root, rel)
		if r, err := filepath.Rel(root, p); err != nil || !filepath.IsLocal(r) || !strings.HasPrefix(p, root+string(filepath.Separator)) {
			return fmt.Errorf("path %q in the release leaves the destination directory", hd.Name)
		}
		switch hd.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(p, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			total += hd.Size
			if hd.Size < 0 || total > maxUnpacked {
				return errors.New("release too large when unpacked")
			}
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				return err
			}
			mode := os.FileMode(0o644)
			if hd.Mode&0o111 != 0 {
				mode = 0o755
			}
			out, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
			if err != nil {
				return err
			}
			_, err = io.Copy(out, io.LimitReader(tr, hd.Size))
			if cerr := out.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return err
			}
		default:
			return fmt.Errorf("unexpected entry type in the release: %q", hd.Name)
		}
	}
}

// copyFile copies src to a new dst (never through an existing file or link).
func copyFile(src, dst string, mode os.FileMode) error {
	os.Remove(dst)
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(dst)
		return err
	}
	return out.Close()
}

func runInstaller(ctx context.Context, dir string, log io.Writer) error {
	cmd := exec.CommandContext(ctx, "/bin/bash", filepath.Join(dir, "install-ubuntu.sh"))
	// On the time limit, ask the installer to stop (its exit trap puts the
	// previous binaries back) instead of killing it outright.
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 3 * time.Minute
	cmd.Dir = dir
	cmd.Stdin = nil
	cmd.Stdout, cmd.Stderr = log, log
	env := []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root", "LANG=C.UTF-8", "TERM=dumb", "OFFPATCH_UPGRADE_FROM_CONSOLE=1"}
	for _, k := range []string{"HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	cmd.Env = env
	return cmd.Run()
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8Start(s[n]) {
		n--
	}
	return s[:n] + "…"
}

func utf8Start(b byte) bool { return b&0xC0 != 0x80 }
