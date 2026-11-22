//go:build windows

package agent

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// wuService is the Windows Update service. wusa.exe needs it to install an
// .msu (it installs from the local file; nothing is downloaded), and
// hardened offline images often have it disabled: wusa then exits with
// 0x80070422 and every .msu fails.
const wuService = "wuauserv"

// installMsu runs wusa for one .msu (logPath: wusa's event log for this
// run). When wusa fails because the Windows Update service is disabled,
// the service is set to Manual for this one install and put back to
// Disabled (and stopped) afterwards; if that is not possible (e.g. Group
// Policy keeps it disabled), DISM installs the .msu instead, which does not
// need the service. The detail says which, and the server records it in the
// target's audit trail. This is a fixed step of the .msu install, not a
// general service-control primitive.
func installMsu(ctx context.Context, sys, file, logPath string) Result {
	wusa := func() Result {
		os.Remove(logPath)
		code, res := runInstallerFor(ctx, msuInstallTimeout, filepath.Join(sys, "wusa.exe"), file, "/quiet", "/norestart", "/log:"+logPath)
		r := classifyInstall("msu", code)
		if res != nil {
			r = *res
		}
		return withWusaEvents(ctx, sys, r, logPath)
	}
	r := wusa()
	if uint32(r.ExitCode) != exitServiceDisabled {
		return r
	}
	restore, err := enableDisabledService(wuService)
	if err != nil {
		d := dismMsu(ctx, sys, file)
		d.Detail = fmt.Sprintf("Windows Update service is disabled and could not be set to Manual (%v): installed with DISM instead; %s", err, d.Detail)
		return d
	}
	r = wusa()
	note := "Windows Update service was disabled: set to Manual for this install"
	if err := restore(); err != nil {
		note += fmt.Sprintf(", but could not set it back to Disabled: %v", err)
	} else {
		note += " and set back to Disabled afterwards"
	}
	r.Detail = note + "; " + r.Detail
	return r
}

// dismMsu installs an .msu with DISM (no Windows Update service needed).
// DISM reports the same servicing codes as wusa.
func dismMsu(ctx context.Context, sys, file string) Result {
	code, res := runInstallerFor(ctx, msuInstallTimeout, filepath.Join(sys, "dism.exe"), "/Online", "/Add-Package", "/PackagePath:"+file, "/Quiet", "/NoRestart")
	if res != nil {
		return *res
	}
	return classifyInstall("msu", code)
}

// withWusaEvents appends the errors wusa wrote to its event log (logPath)
// to a failed result: they explain failures before servicing starts, which
// CBS.log does not cover.
func withWusaEvents(ctx context.Context, sys string, r Result, logPath string) Result {
	if r.State != "failed" || strings.HasPrefix(r.Detail, retryLater) {
		return r
	}
	if _, err := os.Stat(logPath); err != nil {
		return r
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, filepath.Join(sys, "wevtutil.exe"), "qe", logPath, "/lf:true", "/f:text", "/rd:true", "/c:5",
		"/q:*[System[(Level=1 or Level=2)]]").Output()
	if err != nil {
		return r
	}
	if tail := wusaEventTail(string(out)); tail != "" {
		r.Detail += wusaLogHeader + tail
	}
	return r
}

// enableDisabledService sets a Disabled service to Manual start and returns
// the function that puts it back (stopping it first if it is running then,
// as it was not running while disabled).
func enableDisabledService(name string) (restore func() error, err error) {
	m, err := mgr.Connect()
	if err != nil {
		return nil, err
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	cfg, err := s.Config()
	if err != nil {
		return nil, err
	}
	if cfg.StartType != mgr.StartDisabled {
		return nil, fmt.Errorf("%s is not disabled (start type %d)", name, cfg.StartType)
	}
	cfg.StartType = mgr.StartManual
	if err := s.UpdateConfig(cfg); err != nil {
		return nil, err
	}
	return func() error {
		m, err := mgr.Connect()
		if err != nil {
			return err
		}
		defer m.Disconnect()
		s, err := m.OpenService(name)
		if err != nil {
			return err
		}
		defer s.Close()
		if st, err := s.Query(); err == nil && st.State == svc.Running {
			if _, err := s.Control(svc.Stop); err == nil {
				waitState(s, svc.Stopped, serviceStopWait)
			}
		}
		cfg, err := s.Config()
		if err != nil {
			return err
		}
		cfg.StartType = mgr.StartDisabled
		return s.UpdateConfig(cfg)
	}, nil
}
