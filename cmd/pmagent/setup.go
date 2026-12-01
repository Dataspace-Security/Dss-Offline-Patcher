package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"offpatch/internal/agent"
)

// Double-click Windows setup ("pmagent setup", or pmagent.exe started with
// no arguments): the same steps as the console's PowerShell one-line command
// (internal/server/bootstrap_windows.ps1.tmpl), driven by a setup code instead
// of a command line. The operating-system parts sit behind setupOS so the
// flow is tested on any platform.

type setupOS interface {
	// SecureDir creates dir owned by SYSTEM/Administrators and writable by
	// nobody else; a folder someone else created first is moved aside.
	SecureDir(dir string) error
	// Service reports the agent service: whether it exists and runs, and
	// whether it starts automatically.
	Service() (exists, running, auto bool, err error)
	StopService() error
	StartService() error
	// Run starts a program and returns its output and exit code.
	Run(exe string, args ...string) (out string, code int, err error)
	// ServiceProblem is what Windows recorded about the service (state,
	// recent service-control events naming offpatch), for the user.
	ServiceProblem() string
}

type setupRun struct {
	Code   agent.SetupCode
	Dir    string // program folder (C:\Program Files\offpatch)
	State  string // agent state (C:\ProgramData\offpatch)
	OS     setupOS
	Say    func(string)
	Settle time.Duration // wait after starting the service (security software stops new services within seconds)
	Self   string        // path of the running setup program ("" = unknown)
	Now    func() time.Time
}

const exitMarkedForDeleteCode = 3

func (r *setupRun) stamp() string { return r.Now().Format("20060102150405") }

// Do installs (or repairs) the agent and enrolls this computer.
func (r *setupRun) Do(ctx context.Context) (err error) {
	if r.Now == nil {
		r.Now = time.Now
	}
	say := r.Say
	exe := filepath.Join(r.Dir, "pmagent.exe")

	say("Connecting to " + r.Code.ServerURL + " (certificate checked against the setup code)")
	hc, err := agent.SetupClient(r.Code)
	if err != nil {
		return err
	}
	cfg, err := agent.FetchSetupConfig(ctx, hc, r.Code)
	if err != nil {
		return err
	}

	exists, running, _, serr := r.OS.Service()
	if serr != nil {
		return fmt.Errorf("reading the Windows service: %w", serr)
	}
	wasRunning := exists && running
	previous := "" // identity moved aside for a re-enrollment, restored if it fails
	enrolledNow := false
	defer func() {
		if err == nil {
			return
		}
		if previous != "" && !enrolledNow {
			say("Enrollment did not complete: restoring the previous identity from " + previous)
			_ = r.OS.StopService()
			if _, e := os.Stat(r.State); e == nil {
				_ = os.Rename(r.State, r.State+".failed-"+r.stamp())
			}
			if e := os.Rename(previous, r.State); e != nil {
				say("Could not restore " + previous + ": " + e.Error())
			}
		}
		if wasRunning {
			_ = r.OS.StartService() // leave a working agent behind
		}
	}()

	say("Preparing folders")
	if err := r.OS.SecureDir(r.Dir); err != nil {
		return err
	}
	if err := r.OS.SecureDir(r.State); err != nil {
		return err
	}
	enrolled := false
	if old, ok := enrolledServer(r.State); ok {
		enrolled = true
		if old != cfg.ServerURL {
			if err := r.OS.StopService(); err != nil {
				return err
			}
			previous = r.State + ".previous-" + r.stamp()
			say("This computer was enrolled with " + old + "; keeping that identity in " + previous)
			if err := os.Rename(r.State, previous); err != nil {
				return err
			}
			if err := r.OS.SecureDir(r.State); err != nil {
				return err
			}
			enrolled = false
		}
	}

	if have, _ := fileSHA256(exe); strings.EqualFold(have, cfg.ExeSHA256) {
		say("pmagent.exe is already the server's version (SHA-256 " + cfg.ExeSHA256 + ")")
	} else {
		if r.Self != "" && samePath(r.Self, exe) {
			return errors.New("this is the installed agent program, which cannot replace itself: run the downloaded DSS-Patcher-Agent-Setup.exe instead")
		}
		say("Downloading pmagent.exe")
		tmp := exe + ".new" // inside the locked folder, so it cannot be swapped after the hash check
		if err := agent.DownloadVerified(ctx, hc, r.Code, tmp, cfg.ExeSHA256); err != nil {
			return err
		}
		say("  SHA-256 ok (" + cfg.ExeSHA256 + ")")
		if err := r.OS.StopService(); err != nil {
			os.Remove(tmp)
			return err
		}
		if err := os.Rename(tmp, exe); err != nil {
			os.Remove(tmp)
			return fmt.Errorf("replacing %s: %w", exe, err)
		}
	}

	var caFile string
	if cfg.CA != "" {
		caFile = filepath.Join(r.Dir, "ca.pem")
		if err := os.WriteFile(caFile, []byte(cfg.CA+"\n"), 0o644); err != nil {
			return err
		}
		if enrolled {
			// The server's CA was replaced (e.g. created while its clock was
			// ahead): an identity pinned to the old CA never connects again.
			if _, code, _ := r.OS.Run(exe, "same-ca", "-state-dir", r.State, "-ca", caFile); code == 10 {
				previous = r.State + ".previous-" + r.stamp()
				say("The server has a new certificate authority: enrolling this computer again (previous identity kept in " + previous + ")")
				if err := os.Rename(r.State, previous); err != nil {
					return err
				}
				if err := r.OS.SecureDir(r.State); err != nil {
					return err
				}
				enrolled = false
			}
		}
	}

	if enrolled {
		say("Already enrolled: keeping the existing identity and pinned keys")
	} else {
		say("Writing the pinned signing keys")
		olds, _ := filepath.Glob(filepath.Join(r.Dir, "*.pub"))
		for _, o := range olds {
			os.Remove(o)
		}
		var pubs []string
		for i, k := range cfg.Keys {
			p := filepath.Join(r.Dir, "bundle-"+strconv.Itoa(i)+".pub")
			if err := os.WriteFile(p, []byte(k+"\n"), 0o644); err != nil {
				return err
			}
			pubs = append(pubs, p)
		}
		args := []string{"enroll", "-server", cfg.ServerURL, "-token", r.Code.Token, "-pubkey", strings.Join(pubs, ","), "-state-dir", r.State}
		if cfg.Root != "" {
			p := filepath.Join(r.Dir, "root.pub")
			if err := os.WriteFile(p, []byte(cfg.Root+"\n"), 0o644); err != nil {
				return err
			}
			args = append(args, "-root-pubkey", p)
		}
		if caFile != "" {
			args = append(args, "-ca", caFile)
		}
		say("Enrolling with " + cfg.ServerURL)
		out, code, err := r.OS.Run(exe, args...)
		if s := strings.TrimSpace(out); s != "" {
			say("  " + strings.ReplaceAll(s, "\n", "\n  "))
		}
		if err != nil || code != 0 {
			return fmt.Errorf("enrollment failed (exit code %d)", code)
		}
		enrolledNow = true
	}

	if exists {
		say("Repairing the Windows service")
	} else {
		say("Installing the Windows service")
	}
	out, code, rerr := r.OS.Run(exe, "service", "install", "-state-dir", r.State)
	if code == exitMarkedForDeleteCode {
		return errors.New("the offpatch-agent service is marked for deletion (Services shows it as Disabled): close the Services window, Event Viewer and Task Manager, then run this setup again (or restart the computer first)")
	}
	if rerr != nil || code != 0 {
		return fmt.Errorf("service install failed (exit code %d): %s", code, strings.TrimSpace(out))
	}
	if err := r.OS.StartService(); err != nil {
		say(r.OS.ServiceProblem())
		return fmt.Errorf("the service did not start: %w", err)
	}
	say(fmt.Sprintf("Checking that the service keeps running (%d s)", int(r.Settle.Seconds())))
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(r.Settle):
	}
	_, running, auto, serr := r.OS.Service()
	if serr != nil || !running || !auto {
		say(r.OS.ServiceProblem())
		return errors.New("the offpatch-agent service was stopped or changed right after it started: endpoint security (antivirus) may have blocked it; see above")
	}
	say("Done: this computer now checks in with " + cfg.ServerURL + ". It shows in the console under Endpoints.")
	return nil
}

func fileSHA256(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func samePath(a, b string) bool {
	if ra, err := filepath.EvalSymlinks(a); err == nil {
		a = ra
	}
	if rb, err := filepath.EvalSymlinks(b); err == nil {
		b = rb
	}
	return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
}

// enrolledServer: the server an existing identity in dir is enrolled with.
func enrolledServer(dir string) (string, bool) {
	b, err := os.ReadFile(filepath.Join(dir, "agent.json"))
	if err != nil {
		return "", false
	}
	var st struct {
		ServerURL string `json:"server_url"`
	}
	if json.Unmarshal(b, &st) != nil {
		return "", false
	}
	return st.ServerURL, true
}

// setupCodeFile looks next to the setup program (usually Downloads) for the
// setup-code file the console offers (DSS-Patcher-setup-code*.txt), so the
// code is filled in without pasting. When files with different codes are
// there, none is used (the window then asks for the code, and always shows
// the server before installing): a file someone else dropped there must not
// choose the server. It returns the code and the file it came from.
func setupCodeFile(exeDir string) (code, file string) {
	ms, _ := filepath.Glob(filepath.Join(exeDir, "*.txt"))
	for _, m := range ms {
		if !strings.HasPrefix(strings.ToLower(filepath.Base(m)), "dss-patcher-setup-code") {
			continue
		}
		st, err := os.Stat(m)
		if err != nil || !st.Mode().IsRegular() || st.Size() > 4096 {
			continue
		}
		b, err := os.ReadFile(m)
		if err != nil {
			continue
		}
		c := agent.FindSetupCode(string(b))
		if c == "" {
			continue
		}
		if code != "" && c != code {
			return "", ""
		}
		code, file = c, m
	}
	return code, file
}
