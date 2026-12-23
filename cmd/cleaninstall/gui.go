//go:build windows

package main

import (
	"context"
	"fmt"
	"path/filepath"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"offline.management/diskimager/internal/agent"
	"offline.management/diskimager/internal/cloud"
	"offline.management/diskimager/internal/winsys"
)

// The window: what Clean Install is doing, in a sentence, and a button to
// the PC's page, where the steps are.

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	gdi32    = windows.NewLazySystemDLL("gdi32.dll")
	comctl32 = windows.NewLazySystemDLL("comctl32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")

	procRegisterClassExW = user32.NewProc("RegisterClassExW")
	procCreateWindowExW  = user32.NewProc("CreateWindowExW")
	procDefWindowProcW   = user32.NewProc("DefWindowProcW")
	procGetMessageW      = user32.NewProc("GetMessageW")
	procTranslateMessage = user32.NewProc("TranslateMessage")
	procDispatchMessageW = user32.NewProc("DispatchMessageW")
	procIsDialogMessageW = user32.NewProc("IsDialogMessageW")
	procPostQuitMessage  = user32.NewProc("PostQuitMessage")
	procSendMessageW     = user32.NewProc("SendMessageW")
	procSetWindowTextW   = user32.NewProc("SetWindowTextW")
	procEnableWindow     = user32.NewProc("EnableWindow")
	procShowWindow       = user32.NewProc("ShowWindow")
	procMessageBoxW      = user32.NewProc("MessageBoxW")
	procSetTimer         = user32.NewProc("SetTimer")
	procLoadCursorW      = user32.NewProc("LoadCursorW")
	procLoadIconW        = user32.NewProc("LoadIconW")
	procDestroyWindow    = user32.NewProc("DestroyWindow")
	procGetSystemMetrics = user32.NewProc("GetSystemMetrics")
	procAdjustWindowRect = user32.NewProc("AdjustWindowRectEx")
	procGetDpiForSystem  = user32.NewProc("GetDpiForSystem")
	procCreateFontW      = gdi32.NewProc("CreateFontW")
	procCreateSolidBrush = gdi32.NewProc("CreateSolidBrush")
	procSetTextColor     = gdi32.NewProc("SetTextColor")
	procSetBkColor       = gdi32.NewProc("SetBkColor")
	procInitCommonCtrls  = comctl32.NewProc("InitCommonControlsEx")
	procGetModuleHandleW = kernel32.NewProc("GetModuleHandleW")
)

const (
	wsCaption, wsSysMenu, wsMinimizeBox = 0x00C00000, 0x00080000, 0x00020000
	wsChild, wsVisible, wsTabStop       = 0x40000000, 0x10000000, 0x00010000
	bsPushButton, bsDefPushButton       = 0x0, 0x1
	ssNoPrefix                          = 0x80
	pbsMarquee                          = 0x08
	wmDestroy, wmClose, wmSetFont       = 0x0002, 0x0010, 0x0030
	wmCommand, wmTimer, wmCtlColorStat  = 0x0111, 0x0113, 0x0138
	pbmSetMarquee                       = 0x0400 + 10
	mbYesNo, mbIconError, mbIconWarning = 0x04, 0x10, 0x30
	mbIconInfo, idYes                   = 0x40, 6
	swShow, swHide                      = 5, 0
	idOpen, idClose                     = 1, 2
)

type wndClassEx struct {
	cbSize, style           uint32
	lpfnWndProc             uintptr
	cbClsExtra, cbWndExtra  int32
	hInstance, hIcon        uintptr
	hCursor, hbrBackground  uintptr
	lpszMenuName, lpszClass *uint16
	hIconSm                 uintptr
}

type winMsg struct {
	hwnd           uintptr
	message        uint32
	wParam, lParam uintptr
	time           uint32
	ptX, ptY       int32
	lPrivate       uint32
}

func messageBox(owner uintptr, text, caption string, flags uint32) int {
	r, _, _ := procMessageBoxW.Call(owner, uintptr(unsafe.Pointer(u16(text))), uintptr(unsafe.Pointer(u16(caption))), uintptr(flags))
	return int(r)
}

func send(h uintptr, msg uint32, w, l uintptr) uintptr {
	r, _, _ := procSendMessageW.Call(h, uintptr(msg), w, l)
	return r
}

func setText(h uintptr, s string) { procSetWindowTextW.Call(h, uintptr(unsafe.Pointer(u16(s)))) }

func enable(h uintptr, on bool) {
	v := uintptr(0)
	if on {
		v = 1
	}
	procEnableWindow.Call(h, v)
}

func show(h uintptr, on bool) {
	v := uintptr(swHide)
	if on {
		v = swShow
	}
	procShowWindow.Call(h, v)
}

// ui is the window's state; the agent's fields are guarded by mu.
type ui struct {
	hwnd, heading, status, bar, note, open, close uintptr
	white                                         uintptr

	mu     sync.Mutex
	a      *agent.Agent
	stop   func()
	err    string
	url    string
	opened bool

	old *oldFiles // "Open my old files" (from the stick) instead of Clean Install
}

var (
	win    ui
	guiLog = &winsys.Log{}
)

// agent is the portal client acting as this PC, or nil.
func (u *ui) agent() *cloud.Client {
	u.mu.Lock()
	a := u.a
	u.mu.Unlock()
	if a == nil {
		return nil
	}
	return a.Client()
}

// runWindow shows the window and runs Clean Install while it is open, or
// with old the "Open my old files" wizard.
func runWindow(old *oldFiles) {
	win.old = old
	runtime.LockOSThread()
	guiLog.Path = filepath.Join(dataDir(), "logs", "clean-install.log")
	if err := winsys.SecureDir(dataDir()); err != nil {
		messageBox(0, "Clean Install could not create "+dataDir()+":\n\n"+err.Error(), appName, mbIconError)
		return
	}
	icc := [2]uint32{8, 0x20 | 0x4000}
	procInitCommonCtrls.Call(uintptr(unsafe.Pointer(&icc)))
	hInst, _, _ := procGetModuleHandleW.Call(0)
	icon, _, _ := procLoadIconW.Call(hInst, 1)
	cursor, _, _ := procLoadCursorW.Call(0, 32512)
	win.white, _, _ = procCreateSolidBrush.Call(0xFFFFFF)
	class := u16("CleanInstallWindow")
	wc := wndClassEx{lpfnWndProc: windows.NewCallback(wndProc), hInstance: hInst, hIcon: icon, hIconSm: icon,
		hCursor: cursor, hbrBackground: win.white, lpszClass: class}
	wc.cbSize = uint32(unsafe.Sizeof(wc))
	procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	dpi := uintptr(96)
	if d, _, _ := procGetDpiForSystem.Call(); d != 0 {
		dpi = d
	}
	px := func(v int) uintptr { return uintptr(v) * dpi / 96 }
	const cw, ch = 540, 260
	style := uintptr(wsCaption | wsSysMenu | wsMinimizeBox)
	rc := [4]int32{0, 0, int32(px(cw)), int32(px(ch))}
	procAdjustWindowRect.Call(uintptr(unsafe.Pointer(&rc)), style, 0, 0)
	w, h := uintptr(rc[2]-rc[0]), uintptr(rc[3]-rc[1])
	sw, _, _ := procGetSystemMetrics.Call(0)
	sh, _, _ := procGetSystemMetrics.Call(1)
	win.hwnd, _, _ = procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(u16(appName))), style,
		(sw-w)/2, (sh-h)/3, w, h, 0, 0, hInst, 0)

	font := func(pt int, weight int) uintptr {
		f, _, _ := procCreateFontW.Call(uintptr(-(pt*int(dpi)+36)/72), 0, 0, 0, uintptr(weight), 0, 0, 0, 1, 0, 0, 5, 0,
			uintptr(unsafe.Pointer(u16("Segoe UI"))))
		return f
	}
	big, normal, small := font(18, 600), font(11, 400), font(9, 400)
	ctl := func(class, text string, style uintptr, x, y, cw, ch int, id uintptr, f uintptr) uintptr {
		hw, _, _ := procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(u16(class))), uintptr(unsafe.Pointer(u16(text))),
			wsChild|wsVisible|style, px(x), px(y), px(cw), px(ch), win.hwnd, id, hInst, 0)
		send(hw, wmSetFont, f, 1)
		return hw
	}
	win.heading = ctl("STATIC", "Clean Install", ssNoPrefix, 28, 22, 484, 34, 0, big)
	win.status = ctl("STATIC", "Starting…", ssNoPrefix, 28, 64, 484, 46, 0, normal)
	win.bar = ctl("msctls_progress32", "", pbsMarquee, 28, 116, 484, 6, 0, normal)
	win.note = ctl("STATIC", "Keep this window open until the USB stick is written. The steps are on your PC's page.", ssNoPrefix, 28, 134, 484, 60, 0, small)
	win.close = ctl("BUTTON", "Close", wsTabStop|bsPushButton, 282, 204, 90, 34, idClose, normal)
	win.open = ctl("BUTTON", "Open my PC's page", wsTabStop|bsDefPushButton, 382, 204, 130, 34, idOpen, normal)

	if old == nil {
		start()
	}
	refresh()
	procSetTimer.Call(win.hwnd, 1, 500, 0)
	procShowWindow.Call(win.hwnd, swShow)
	var m winMsg
	for {
		r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		if d, _, _ := procIsDialogMessageW.Call(win.hwnd, uintptr(unsafe.Pointer(&m))); d != 0 {
			continue
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
	win.mu.Lock()
	stop := win.stop
	win.mu.Unlock()
	if stop != nil {
		stop()
	}
}

// start runs the agent: it registers the PC, reads it, and writes the
// stick when the page asks.
func start() {
	a, err := newAgent(guiLog.Printf)
	if err != nil {
		win.mu.Lock()
		win.err = err.Error()
		win.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.Run(ctx); close(done) }()
	a.Gather()
	go watchISOs(ctx)
	win.mu.Lock()
	win.a, win.stop = a, func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
		}
	}
	win.mu.Unlock()
}

// view is what the window shows.
type view struct {
	status       string
	working, can bool
}

func current() view {
	win.mu.Lock()
	a, e := win.a, win.err
	win.mu.Unlock()
	if a == nil {
		return view{status: "Clean Install could not start: " + e}
	}
	st := a.Status()
	win.mu.Lock()
	if st.StatusURL != "" {
		win.url = st.StatusURL
	}
	win.mu.Unlock()
	w := stickState()
	switch {
	case !st.Registered && st.Error != "":
		return view{status: "Can't reach the website yet: " + st.Error, working: true}
	case !st.Registered:
		return view{status: "Connecting to the website…", working: true}
	case w != nil && w.Running():
		pct := ""
		if w.Total > 0 {
			pct = fmt.Sprintf(" (%d%%)", w.Done*100/w.Total)
		}
		what := "Writing the USB stick"
		switch w.State {
		case "backup":
			what = "Making a backup of this PC on the stick"
			if w.Total == 0 && w.Step != "" {
				what += " (" + w.Step + ")"
			}
		case "checking":
			what = "Checking the backup"
		}
		return view{status: what + pct + ". Don't unplug it. This is the longest part.", working: true, can: true}
	case w != nil && w.State == "failed":
		return view{status: "The USB stick was not written: " + w.Error, can: true}
	case w != nil && w.State == "done":
		if s, busy := sendingState(); s != "" {
			return view{status: s, working: busy, can: true}
		}
		return view{status: "The USB stick is ready. Follow the last step on your PC's page.", can: true}
	case st.Gathered == "" && st.GatherErr == "":
		return view{status: "Looking at this PC…", working: true, can: true}
	case st.GatherErr != "":
		return view{status: "Could not read this PC: " + st.GatherErr, can: true}
	}
	return view{status: "Your PC's page is open in your browser. Follow the steps there.", can: true}
}

var shown view

// refresh brings the window up to date, and opens the page the first time
// it exists.
func refresh() {
	if win.old != nil {
		refreshOld()
		return
	}
	v := current()
	if v.status != shown.status {
		setText(win.status, v.status)
	}
	if v.working != shown.working || shown.status == "" {
		show(win.bar, v.working)
		w := uintptr(0)
		if v.working {
			w = 1
		}
		send(win.bar, pbmSetMarquee, w, 30)
	}
	enable(win.open, v.can)
	win.mu.Lock()
	url, opened := win.url, win.opened
	if url != "" && !opened {
		win.opened = true
	}
	win.mu.Unlock()
	if url != "" && !opened {
		openBrowser(url)
	}
	shown = v
}

func wndProc(hwnd uintptr, msg uint32, wp, lp uintptr) uintptr {
	switch msg {
	case wmTimer:
		refresh()
		return 0
	case wmCtlColorStat:
		procSetBkColor.Call(wp, 0xFFFFFF)
		if lp == win.note {
			procSetTextColor.Call(wp, 0x5C5C5C)
		} else if lp == win.heading {
			procSetTextColor.Call(wp, 0x4D7A1F)
		} else {
			procSetTextColor.Call(wp, 0x1F1F1F)
		}
		return win.white
	case wmCommand:
		switch wp & 0xFFFF {
		case idOpen:
			if win.old != nil {
				win.old.primary()
				refreshOld()
				return 0
			}
			win.mu.Lock()
			url := win.url
			win.mu.Unlock()
			if url != "" {
				openBrowser(url)
			}
		case idClose:
			procSendMessageW.Call(hwnd, wmClose, 0, 0)
		}
		return 0
	case wmClose:
		if win.old != nil {
			if win.old.canClose(hwnd) {
				procDestroyWindow.Call(hwnd)
			}
			return 0
		}
		if stickState().Running() && messageBox(hwnd, "The USB stick is being written. Close Clean Install anyway? The stick will not work.", appName, mbYesNo|mbIconWarning) != idYes {
			return 0
		}
		procDestroyWindow.Call(hwnd)
		return 0
	case wmDestroy:
		procPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wp, lp)
	return r
}

var shownOld [5]string

// refreshOld shows the old-files wizard's page.
func refreshOld() {
	heading, status, note, primary, secondary, working, can := win.old.view()
	for i, c := range []struct {
		h    uintptr
		text string
	}{{win.heading, heading}, {win.status, status}, {win.note, note}, {win.open, primary}, {win.close, secondary}} {
		if shownOld[i] != c.text {
			setText(c.h, c.text)
			shownOld[i] = c.text
		}
	}
	show(win.open, primary != "")
	enable(win.open, can)
	show(win.bar, working)
	w := uintptr(0)
	if working {
		w = 1
	}
	send(win.bar, pbmSetMarquee, w, 30)
}
