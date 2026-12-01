//go:build windows

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"offpatch/internal/agent"
)

// setupMain is "pmagent setup [-gui] [-code CODE]"; pmagent.exe started with
// no arguments (a double-click) is "setup -gui".
func setupMain(args []string) int {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	code := fs.String("code", "", "setup code from the console (Endpoints): DSS1-…")
	gui := fs.Bool("gui", false, "show the setup window (the default when pmagent.exe is started with no arguments)")
	relaunched := fs.Bool("elevated", false, "internal: this is the copy started after the administrator prompt")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *gui {
		hideOwnConsole()
	}
	if !elevated() && (!*gui || *relaunched) {
		// The command-line form is run from an elevated prompt (its output
		// would be lost in a new window); a relaunched copy that is still not
		// elevated (UAC turned off, standard user) must not relaunch again.
		msg := "Setting up the agent needs administrator rights: run it from an elevated prompt (right-click, \"Run as administrator\")."
		if *gui {
			messageBox(0, "DSS Patcher Agent Setup needs administrator rights, and Windows did not grant them. Sign in as an administrator, or ask your IT administrator.", setupTitle, mbIconWarning)
		} else {
			fmt.Fprintln(os.Stderr, msg)
		}
		return 1
	}
	if !elevated() {
		// Ask Windows for administrator approval (UAC) and run again.
		exe, err := os.Executable()
		if err == nil {
			params := []string{"setup", "-gui", "-elevated"}
			if *code != "" {
				params = append(params, "-code", *code)
			}
			for i, p := range params {
				params[i] = windows.EscapeArg(p)
			}
			err = shellExecuteRunAs(exe, strings.Join(params, " "), filepath.Dir(exe))
		}
		if err == nil {
			return 0
		}
		msg := "DSS Patcher Agent Setup needs administrator approval to install the agent service. Run it again and choose Yes, or ask your IT administrator."
		if !errors.Is(err, windows.ERROR_CANCELLED) {
			msg += "\n\n(" + err.Error() + ")"
		}
		if *gui {
			messageBox(0, msg, setupTitle, mbIconWarning)
		} else {
			fmt.Fprintln(os.Stderr, msg)
		}
		return 1
	}
	if *gui {
		prefill, file := *code, ""
		if prefill == "" {
			if exe, err := os.Executable(); err == nil {
				prefill, file = setupCodeFile(filepath.Dir(exe))
			}
		}
		return runSetupWindow(prefill, file)
	}
	c, err := agent.ParseSetupCode(*code)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	r := newSetupRun(c, func(s string) { fmt.Println(s) })
	if err := r.Do(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	return 0
}

func newSetupRun(c agent.SetupCode, say func(string)) *setupRun {
	self, _ := os.Executable()
	return &setupRun{Code: c, Dir: filepath.Join(os.Getenv("ProgramFiles"), "offpatch"), State: defaultStateDir(),
		OS: winSetupOS{}, Say: say, Settle: 15 * time.Second, Self: self}
}

func elevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

func shellExecuteRunAs(exe, params, dir string) error {
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exe)
	par, _ := windows.UTF16PtrFromString(params)
	d, _ := windows.UTF16PtrFromString(dir)
	return windows.ShellExecute(0, verb, file, par, d, windows.SW_SHOWNORMAL)
}

var (
	kernel32               = windows.NewLazySystemDLL("kernel32.dll")
	procGetConsoleWindow   = kernel32.NewProc("GetConsoleWindow")
	procGetConsoleProcList = kernel32.NewProc("GetConsoleProcessList")
)

// hideOwnConsole hides the console window Windows opened for a double-click
// (pmagent.exe is a console program); a console shared with a prompt the user
// typed in stays as it is.
func hideOwnConsole() {
	var ids [4]uint32
	n, _, _ := procGetConsoleProcList.Call(uintptr(unsafePtr(&ids[0])), uintptr(len(ids)))
	if n != 1 {
		return
	}
	if h, _, _ := procGetConsoleWindow.Call(); h != 0 {
		procShowWindow.Call(h, 0) // SW_HIDE
	}
}

type winSetupOS struct{}

// SecureDir does what the PowerShell installer's Secure-Dir does: a folder
// that is a junction or not owned by SYSTEM or Administrators (someone else
// created it first) is moved aside; then the folder is owned by
// Administrators, only SYSTEM and Administrators have access (no entry for
// the installing account: its unelevated programs share its SID), and files
// already in it lose their own permissions and inherit that.
func (o winSetupOS) SecureDir(dir string) error {
	if p, err := windows.UTF16PtrFromString(dir); err == nil {
		if attrs, err := windows.GetFileAttributes(p); err == nil {
			trusted := attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 && attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0 && ownedByAdmins(dir)
			if !trusted {
				aside := dir + ".untrusted-" + time.Now().Format("20060102150405")
				if err := os.Rename(dir, aside); err != nil {
					return fmt.Errorf("%s was not created by an administrator and could not be moved aside: %w", dir, err)
				}
			}
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	icacls := filepath.Join(os.Getenv("SystemRoot"), "System32", "icacls.exe")
	if out, code, err := o.Run(icacls, dir, "/setowner", "*S-1-5-32-544", "/T", "/C", "/Q"); err != nil || code != 0 {
		return fmt.Errorf("icacls /setowner on %s failed (%d): %s", dir, code, strings.TrimSpace(out))
	}
	if out, code, err := o.Run(icacls, dir, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "/Q"); err != nil || code != 0 {
		return fmt.Errorf("icacls on %s failed (%d): %s", dir, code, strings.TrimSpace(out))
	}
	if ents, _ := os.ReadDir(dir); len(ents) > 0 {
		if out, code, err := o.Run(icacls, filepath.Join(dir, "*"), "/reset", "/T", "/C", "/Q"); err != nil || code != 0 {
			return fmt.Errorf("icacls /reset in %s failed (%d): %s", dir, code, strings.TrimSpace(out))
		}
	}
	return nil
}

// ownedByAdmins: the owner is SYSTEM or the Administrators group.
func ownedByAdmins(dir string) bool {
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return false
	}
	return owner.IsWellKnown(windows.WinLocalSystemSid) || owner.IsWellKnown(windows.WinBuiltinAdministratorsSid)
}

func openAgentService() (*mgr.Mgr, *mgr.Service, error) {
	m, err := mgr.Connect()
	if err != nil {
		return nil, nil, err
	}
	s, err := m.OpenService(serviceName)
	if err != nil {
		m.Disconnect()
		return nil, nil, err
	}
	return m, s, nil
}

func (winSetupOS) Service() (exists, running, auto bool, err error) {
	m, s, err := openAgentService()
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return false, false, false, nil
	}
	if err != nil {
		return false, false, false, err
	}
	defer m.Disconnect()
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return true, false, false, err
	}
	cfg, err := s.Config()
	if err != nil {
		return true, st.State == svc.Running, false, err
	}
	return true, st.State == svc.Running, cfg.StartType == mgr.StartAutomatic, nil
}

func (winSetupOS) StopService() error {
	m, s, err := openAgentService()
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil
	}
	if err != nil {
		return err
	}
	defer m.Disconnect()
	defer s.Close()
	st, err := s.Query()
	if err != nil || st.State == svc.Stopped {
		return err
	}
	if st.State != svc.StopPending {
		if _, err := s.Control(svc.Stop); err != nil {
			return fmt.Errorf("stopping the agent service: %w", err)
		}
	}
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(500 * time.Millisecond) {
		if st, err = s.Query(); err == nil && st.State == svc.Stopped {
			return nil
		}
	}
	return errors.New("the agent service did not stop within 30 s")
}

func (winSetupOS) StartService() error {
	m, s, err := openAgentService()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	defer s.Close()
	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return err
	}
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(500 * time.Millisecond) {
		st, err := s.Query()
		if err != nil {
			return err
		}
		switch st.State {
		case svc.Running:
			return nil
		case svc.Stopped:
			return fmt.Errorf("it stopped again (exit code %d)", st.Win32ExitCode)
		}
	}
	return errors.New("it did not start within 30 s")
}

func (winSetupOS) Run(exe string, args ...string) (string, int, error) {
	cmd := exec.Command(exe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	out, err := cmd.CombinedOutput()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return string(out), ee.ExitCode(), nil
	}
	if err != nil {
		return string(out), -1, err
	}
	return string(out), 0, nil
}

func (o winSetupOS) ServiceProblem() string {
	var b strings.Builder
	b.WriteString("The offpatch-agent service is not running as it should. What Windows reports:\n")
	if m, s, err := openAgentService(); err == nil {
		if st, err := s.Query(); err == nil {
			fmt.Fprintf(&b, "  state %d, exit code %d\n", st.State, st.Win32ExitCode)
		}
		if cfg, err := s.Config(); err == nil {
			start := map[uint32]string{mgr.StartAutomatic: "automatic", mgr.StartManual: "manual", mgr.StartDisabled: "DISABLED"}[cfg.StartType]
			fmt.Fprintf(&b, "  start type %s, program %s\n", start, cfg.BinaryPathName)
		}
		s.Close()
		m.Disconnect()
	}
	out, _, _ := o.Run(filepath.Join(os.Getenv("SystemRoot"), "System32", "wevtutil.exe"), "qe", "System",
		"/q:*[System[(EventID=7000 or EventID=7009 or EventID=7023 or EventID=7024 or EventID=7031 or EventID=7034 or EventID=7040)]]",
		"/c:300", "/rd:true", "/f:text")
	n := 0
	for _, ev := range strings.Split(out, "Event[") {
		if n < 6 && strings.Contains(strings.ToLower(ev), "offpatch") {
			b.WriteString("  Event[" + strings.TrimSpace(ev) + "\n")
			n++
		}
	}
	b.WriteString("If endpoint security (antivirus, e.g. Trend Micro Apex One) blocked or disabled it, ask your security team to allow " +
		"C:\\Program Files\\offpatch\\pmagent.exe (and wusa.exe, msiexec.exe, dism.exe it starts), the folders C:\\Program Files\\offpatch and " +
		"C:\\ProgramData\\offpatch, and the service offpatch-agent. Event 7040 names the account that changed the service.")
	return b.String()
}
