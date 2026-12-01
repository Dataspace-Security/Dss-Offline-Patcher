//go:build windows

package main

import (
	"context"
	"os"
	"runtime"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"

	"offpatch/internal/agent"
)

// The setup window: plain Win32 (no CGO, no resources), so pmagent.exe stays
// one file. A code field, Install and Close buttons and a progress log; the
// work runs on a goroutine and reports to the window thread by PostMessage.

const setupTitle = "DSS Patcher Agent Setup"

var (
	user32               = windows.NewLazySystemDLL("user32.dll")
	gdi32                = windows.NewLazySystemDLL("gdi32.dll")
	procRegisterClassEx  = user32.NewProc("RegisterClassExW")
	procCreateWindowEx   = user32.NewProc("CreateWindowExW")
	procDefWindowProc    = user32.NewProc("DefWindowProcW")
	procGetMessage       = user32.NewProc("GetMessageW")
	procTranslateMessage = user32.NewProc("TranslateMessage")
	procDispatchMessage  = user32.NewProc("DispatchMessageW")
	procIsDialogMessage  = user32.NewProc("IsDialogMessageW")
	procPostQuitMessage  = user32.NewProc("PostQuitMessage")
	procPostMessage      = user32.NewProc("PostMessageW")
	procSendMessage      = user32.NewProc("SendMessageW")
	procSetWindowText    = user32.NewProc("SetWindowTextW")
	procGetWindowText    = user32.NewProc("GetWindowTextW")
	procGetWindowTextLen = user32.NewProc("GetWindowTextLengthW")
	procEnableWindow     = user32.NewProc("EnableWindow")
	procShowWindow       = user32.NewProc("ShowWindow")
	procUpdateWindow     = user32.NewProc("UpdateWindow")
	procDestroyWindow    = user32.NewProc("DestroyWindow")
	procMessageBox       = user32.NewProc("MessageBoxW")
	procLoadIcon         = user32.NewProc("LoadIconW")
	procLoadCursor       = user32.NewProc("LoadCursorW")
	procGetSystemMetrics = user32.NewProc("GetSystemMetrics")
	procSetFocus         = user32.NewProc("SetFocus")
	procSetForegroundWin = user32.NewProc("SetForegroundWindow")
	procGetStockObject   = gdi32.NewProc("GetStockObject")
	procGetModuleHandle  = kernel32.NewProc("GetModuleHandleW")
)

const (
	wmDestroy      = 0x0002
	wmClose        = 0x0010
	wmSetFont      = 0x0030
	wmCommand      = 0x0111
	wmApp          = 0x8000
	wmProgress     = wmApp + 1
	wmFinished     = wmApp + 2
	emSetSel       = 0x00B1
	emScroll       = 0x00B7
	wsOverlap      = 0x00CF0000 &^ 0x00010000 &^ 0x00040000 // caption, sysmenu, minimize; not resizable or maximizable
	wsChild        = 0x40000000
	wsVisible      = 0x10000000
	wsTabStop      = 0x00010000
	wsBorder       = 0x00800000
	wsVScroll      = 0x00200000
	esAutoH        = 0x0080
	esMulti        = 0x0004
	esReadOnly     = 0x0800
	esAutoV        = 0x0040
	bsDefPush      = 0x0001
	wsExClient     = 0x00000200
	idInstall      = 101
	idClose        = 102
	idCode         = 103
	idLog          = 104
	idOK           = 1
	idCancel       = 2
	mbOK           = 0x0
	mbIconInfo     = 0x40
	mbYesNo        = 0x4
	mbIconQuestion = 0x20
	idYes          = 6
	mbIconWarning  = 0x30
	mbIconError    = 0x10
	smCXScreen     = 0
	smCYScreen     = 1
)

type wndClassEx struct {
	size       uint32
	style      uint32
	wndProc    uintptr
	clsExtra   int32
	wndExtra   int32
	instance   uintptr
	icon       uintptr
	cursor     uintptr
	background uintptr
	menuName   *uint16
	className  *uint16
	iconSm     uintptr
}

type winMsg struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      struct{ x, y int32 }
	private uint32
}

func unsafePtr[T any](p *T) unsafe.Pointer { return unsafe.Pointer(p) }

func utf16(s string) *uint16 {
	p, _ := windows.UTF16PtrFromString(s)
	return p
}

func messageBox(hwnd uintptr, text, title string, flags uintptr) {
	messageBoxResult(hwnd, text, title, flags)
}

func messageBoxResult(hwnd uintptr, text, title string, flags uintptr) uintptr {
	r, _, _ := procMessageBox.Call(hwnd, uintptr(unsafe.Pointer(utf16(text))), uintptr(unsafe.Pointer(utf16(title))), flags)
	return r
}

func setText(hwnd uintptr, s string) {
	procSetWindowText.Call(hwnd, uintptr(unsafe.Pointer(utf16(s))))
}

func getText(hwnd uintptr) string {
	n, _, _ := procGetWindowTextLen.Call(hwnd)
	buf := make([]uint16, n+1)
	procGetWindowText.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), n+1)
	return windows.UTF16ToString(buf)
}

func enable(hwnd uintptr, on bool) {
	v := uintptr(0)
	if on {
		v = 1
	}
	procEnableWindow.Call(hwnd, v)
}

type setupWindow struct {
	main, code, install, closeBtn, log uintptr
	mu                                 sync.Mutex
	lines                              []string
	running                            bool
	codeFile                           string
	result                             error
	done                               bool
}

var theSetup *setupWindow

func (w *setupWindow) say(s string) {
	w.mu.Lock()
	w.lines = append(w.lines, strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")...)
	w.mu.Unlock()
	procPostMessage.Call(w.main, wmProgress, 0, 0)
}

func (w *setupWindow) start() {
	if w.running || w.done {
		return
	}
	c, err := agent.ParseSetupCode(getText(w.code))
	if err != nil {
		messageBox(w.main, err.Error(), setupTitle, mbIconWarning)
		procSetFocus.Call(w.code)
		return
	}
	// Always show which server the code points to: a code (or a code file
	// someone else left next to this program) chooses the server this PC
	// will trust and take its agent from.
	q := "Connect this computer to this DSS Patcher server?\n\n    " + c.ServerURL +
		"\n\nCertificate fingerprint: " + c.CASHA256[:16] + "…" +
		"\n\nContinue only if this is your organisation's patch server (ask your IT department if you are not sure)."
	if r := messageBoxResult(w.main, q, setupTitle, mbYesNo|mbIconQuestion); r != idYes {
		return
	}
	w.running, w.done = true, false
	w.mu.Lock()
	w.lines = nil
	w.mu.Unlock()
	enable(w.install, false)
	enable(w.code, false)
	enable(w.closeBtn, false)
	go func() {
		r := newSetupRun(c, w.say)
		err := r.Do(context.Background())
		w.mu.Lock()
		w.result = err
		w.mu.Unlock()
		if err != nil {
			w.say("FAILED: " + err.Error())
		}
		procPostMessage.Call(w.main, wmFinished, 0, 0)
	}()
}

func setupWndProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	w := theSetup
	switch uint32(msg) {
	case wmCommand:
		switch wParam & 0xFFFF {
		case idInstall, idOK:
			w.start()
			return 0
		case idClose, idCancel:
			procPostMessage.Call(hwnd, wmClose, 0, 0)
			return 0
		}
	case wmProgress:
		w.mu.Lock()
		text := strings.Join(w.lines, "\r\n")
		w.mu.Unlock()
		setText(w.log, text)
		procSendMessage.Call(w.log, emSetSel, uintptr(len(text)), uintptr(len(text)))
		procSendMessage.Call(w.log, 0x00B7, 0, 0) // EM_SCROLLCARET
		return 0
	case wmFinished:
		w.mu.Lock()
		err := w.result
		w.mu.Unlock()
		w.running, w.done = false, err == nil
		enable(w.closeBtn, true)
		if err != nil {
			enable(w.install, true)
			enable(w.code, true)
			messageBox(hwnd, "The agent was not installed:\n\n"+err.Error()+"\n\nThe log in this window has the details. Fix the cause and click Install again.", setupTitle, mbIconError)
		} else {
			setText(w.install, "Installed")
			enable(w.install, false)
			messageBox(hwnd, "This computer is now managed by DSS Patcher.\n\nIt appears in the console under Endpoints within a minute.", setupTitle, mbIconInfo)
			if w.codeFile != "" {
				q := "Delete the setup code file now?\n\n" + w.codeFile + "\n\nIt contains an enrollment token that can enroll more computers until it expires."
				if messageBoxResult(hwnd, q, setupTitle, mbYesNo|mbIconQuestion) == idYes {
					if err := os.Remove(w.codeFile); err != nil {
						messageBox(hwnd, "Could not delete it: "+err.Error(), setupTitle, mbIconWarning)
					}
				}
			}
		}
		return 0
	case wmClose:
		if w.running {
			messageBox(hwnd, "Setup is still working. Please wait until it finishes.", setupTitle, mbIconWarning)
			return 0
		}
		procDestroyWindow.Call(hwnd)
		return 0
	case wmDestroy:
		procPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := procDefWindowProc.Call(hwnd, msg, wParam, lParam)
	return r
}

func child(parent uintptr, class, text string, style uintptr, x, y, cx, cy int, id uintptr, exStyle uintptr, font uintptr) uintptr {
	h, _, _ := procCreateWindowEx.Call(exStyle, uintptr(unsafe.Pointer(utf16(class))), uintptr(unsafe.Pointer(utf16(text))),
		wsChild|wsVisible|style, uintptr(x), uintptr(y), uintptr(cx), uintptr(cy), parent, id, 0, 0)
	procSendMessage.Call(h, wmSetFont, font, 1)
	return h
}

// runSetupWindow shows the window (code prefilled when known) until closed.
func runSetupWindow(prefill, codeFile string) int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	inst, _, _ := procGetModuleHandle.Call(0)
	icon, _, _ := procLoadIcon.Call(0, 32512)     // IDI_APPLICATION
	cursor, _, _ := procLoadCursor.Call(0, 32512) // IDC_ARROW
	font, _, _ := procGetStockObject.Call(17)     // DEFAULT_GUI_FONT
	wc := wndClassEx{wndProc: windows.NewCallback(setupWndProc), instance: inst, icon: icon, cursor: cursor,
		background: 16, className: utf16("DSSPatcherAgentSetup"), iconSm: icon} // COLOR_BTNFACE+1
	wc.size = uint32(unsafe.Sizeof(wc))
	if r, _, err := procRegisterClassEx.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		messageBox(0, "Cannot open the setup window: "+err.Error(), setupTitle, mbIconError)
		return 1
	}
	const W, H = 640, 460
	sw, _, _ := procGetSystemMetrics.Call(smCXScreen)
	sh, _, _ := procGetSystemMetrics.Call(smCYScreen)
	x, y := (int(sw)-W)/2, (int(sh)-H)/2
	if x < 0 {
		x = 0
	}
	if y < 0 {
		y = 0
	}
	theSetup = &setupWindow{codeFile: codeFile}
	w := theSetup
	w.main, _, _ = procCreateWindowEx.Call(0, uintptr(unsafe.Pointer(utf16("DSSPatcherAgentSetup"))), uintptr(unsafe.Pointer(utf16(setupTitle))),
		wsOverlap|wsVisible, uintptr(x), uintptr(y), W, H, 0, 0, inst, 0)
	if w.main == 0 {
		messageBox(0, "Cannot open the setup window.", setupTitle, mbIconError)
		return 1
	}
	child(w.main, "STATIC", "Connect this computer to your DSS Patcher server.", 0, 16, 14, 600, 20, 0, 0, font)
	child(w.main, "STATIC", "Setup code (in the console: Endpoints → Add computers → Windows, \"Setup code\"):", 0, 16, 44, 600, 18, 0, 0, font)
	w.code = child(w.main, "EDIT", prefill, wsTabStop|esAutoH, 16, 66, 600, 24, idCode, wsExClient, font)
	w.install = child(w.main, "BUTTON", "Install", wsTabStop|bsDefPush, 416, 100, 96, 28, idInstall, 0, font)
	w.closeBtn = child(w.main, "BUTTON", "Close", wsTabStop, 520, 100, 96, 28, idClose, 0, font)
	child(w.main, "STATIC", "The code is checked against the server's certificate; the agent is downloaded from your server and verified.", 0, 16, 104, 390, 32, 0, 0, font)
	w.log = child(w.main, "EDIT", "", esMulti|esReadOnly|esAutoV|wsVScroll, 16, 142, 600, 268, idLog, wsExClient, font)
	if prefill != "" {
		setText(w.log, "The setup code was filled in from "+codeFile+". Click Install: you will see which server it connects to before anything is installed.")
	} else {
		setText(w.log, "Paste the setup code above and click Install.")
	}
	procShowWindow.Call(w.main, 1)
	procUpdateWindow.Call(w.main)
	procSetForegroundWin.Call(w.main)
	procSetFocus.Call(w.code)
	var m winMsg
	for {
		r, _, _ := procGetMessage.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		if d, _, _ := procIsDialogMessage.Call(w.main, uintptr(unsafe.Pointer(&m))); d != 0 {
			continue
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		procDispatchMessage.Call(uintptr(unsafe.Pointer(&m)))
	}
	if w.done {
		return 0
	}
	return 1
}
