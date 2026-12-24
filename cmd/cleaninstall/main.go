//go:build windows

// Command cleaninstall is Clean Install (clean-install.exe): for a new PC
// that came full of preinstalled extras, it reads which Windows the PC has,
// its drivers and its Wi-Fi, and writes a USB stick that installs a clean
// copy of the same Windows with them, unattended. The steps and the
// person's choices (privacy, their account) are on the PC's page on the
// website, which this program opens; its window only says what it is
// doing.
//
// On the stick, the same program (ci\ci.exe) runs in Windows PE to find
// the PC's own disk, the only one the stick erases.
package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows"

	"offline.management/diskimager/internal/agent"
	"offline.management/diskimager/internal/cloud"
	api "offline.management/diskimager/internal/uploadapi"
	"offline.management/diskimager/internal/winsys"
)

const (
	appName    = "Clean Install"
	appVersion = "1.0.0"
)

// Set at build time, like DiskImager's.
var (
	cloudURL string
	cloudPin string
)

// diagOnly, set at build time, makes this the console program usbtest.exe:
// only the USB test, asking which disk to erase (build.sh).
var diagOnly string

func main() {
	if diagOnly != "" {
		os.Exit(usbTest(os.Args[1:]))
	}
	cmd := ""
	if len(os.Args) > 1 {
		cmd = strings.ToLower(strings.TrimLeft(os.Args[1], "-/"))
	}
	switch cmd {
	case "pe-disk":
		// In Windows PE, from the stick's install script.
		if len(os.Args) != 4 {
			os.Exit(2)
		}
		os.Exit(peDisk(os.Args[2], os.Args[3]))
	case "pe-report":
		// In Windows PE: pe-report <url file> <stage> <seconds to try> [disk serial].
		if len(os.Args) != 5 && len(os.Args) != 6 {
			os.Exit(2)
		}
		secs, _ := strconv.Atoi(os.Args[4])
		disk := ""
		if len(os.Args) == 6 {
			disk = os.Args[5]
		}
		os.Exit(peReport(os.Args[2], os.Args[3], time.Duration(secs)*time.Second, disk))
	case "pe-newdisk":
		// In Windows PE: pe-newdisk <target.json> <out.cmd> <word typed> (interactive).
		if len(os.Args) != 5 {
			os.Exit(2)
		}
		os.Exit(peNewDisk(os.Args[2], os.Args[3], os.Args[4]))
	case "pe-hasbackup":
		// In Windows PE: pe-hasbackup <target.json> <out.cmd>.
		if len(os.Args) != 4 {
			os.Exit(2)
		}
		os.Exit(peHasBackup(os.Args[2], os.Args[3]))
	case "pe-restore":
		// In Windows PE: pe-restore <backup.json> <disk number> <out.cmd>.
		n, err := strconv.Atoi(os.Args[min(3, len(os.Args)-1)])
		if len(os.Args) != 5 || err != nil {
			os.Exit(2)
		}
		os.Exit(peRestore(os.Args[2], n, os.Args[4]))
	case "usbtest":
		// Diagnostics: why a stick writes slowly (see usbtest.go).
		os.Exit(usbTest(os.Args[2:]))
	default:
		old := oldFilesHere()
		// The Intel and AMD version also starts on an ARM PC (Windows
		// emulates it), but it would report the PC as Intel and make a
		// stick that PC cannot start from: send the person to the ARM one.
		if old == nil && runtime.GOARCH != "arm64" && nativeARM64() {
			messageBox(0, "This PC has an ARM processor (such as Snapdragon). This is the Intel and AMD version of Clean Install, and it cannot make a stick for this PC.\n\nPress OK to download the ARM version, then run that one.", appName, mbIconWarning)
			openBrowser(strings.TrimSuffix(cloudURL, "/") + "/download/clean-install-arm64.exe")
			return
		}
		if !windows.GetCurrentProcessToken().IsElevated() {
			msg := "Clean Install needs administrator rights to read this PC's drivers and write the USB stick."
			if old != nil {
				msg = "Opening your old files needs administrator rights: open it again and press Yes."
			}
			messageBox(0, msg, appName, mbIconWarning)
			return
		}
		runWindow(old)
	}
}

// nativeARM64 reports whether the PC's own processor is ARM64, whatever
// this program was built for.
func nativeARM64() bool {
	var process, native uint16
	if err := windows.IsWow64Process2(windows.CurrentProcess(), &process, &native); err != nil {
		return false
	}
	return native == 0xAA64 // IMAGE_FILE_MACHINE_ARM64
}

// dataDir holds the PC's identity (and so its page's link) and logs; only
// SYSTEM and administrators can read it. Running the program again finds
// the same page.
func dataDir() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, "CleanInstall")
}

func statePath() string { return filepath.Join(dataDir(), "state.json") }

func newAgent(logf func(string, ...any)) (*agent.Agent, error) {
	c, err := cloud.New(cloudURL, cloudPin)
	if err != nil {
		return nil, err
	}
	if err := winsys.SecureDir(dataDir()); err != nil {
		return nil, err
	}
	return agent.New(agent.Config{
		Client:    c,
		StatePath: statePath(),
		Info:      deviceInfo,
		Logf:      logf,
		Version:   appVersion,
		Arch:      runtime.GOARCH,
		App:       api.AppCleanInstall,
		// "Collecting" is reading the PC: its Windows, disk, Wi-Fi and
		// drivers, for the page and the stick.
		Collect:   sendFacts,
		USB:       usbStatus,
		WriteUSB:  startStick,
		CancelUSB: stopStick,
		// The page's "Restart now": starts the PC from the stick, once.
		Restart: func(string) error { return restartToStick() },
	})
}

// deviceInfo is what the website shows about the PC.
func deviceInfo() api.DeviceInfo {
	osv := winsys.ReadOSVersion()
	if osv.Build >= 22000 { // Windows 11 still calls itself Windows 10 here
		osv.ProductName = strings.Replace(osv.ProductName, "Windows 10", "Windows 11", 1)
	}
	return api.DeviceInfo{
		OS:            osv.String(),
		ClientVersion: appVersion,
		Arch:          runtime.GOARCH,
		Hardware:      winsys.SMBIOSSystem().Hardware(),
	}
}

// openBrowser opens url in the person's browser, as the signed-in user.
// Only a page of the website this program talks to is opened: Explorer
// would start a program if it were given one.
func openBrowser(url string) {
	if base := strings.TrimSuffix(cloudURL, "/"); base == "" || !strings.HasPrefix(url, base+"/") || strings.ContainsAny(url, "\"\r\n") {
		guiLog.Printf("not opening %q: it is not a page of %s", url, base)
		return
	}
	windows.ShellExecute(0, u16("open"), u16(explorerExe()), u16(`"`+url+`"`), nil, windows.SW_SHOWNORMAL)
}

// explorerExe is Windows' own Explorer, by its full path: this program
// runs as administrator, and a bare "explorer.exe" could be a file placed
// next to it or in the folder it was started from.
func explorerExe() string {
	winDir, _ := windows.GetSystemWindowsDirectory()
	return filepath.Join(winDir, "explorer.exe")
}

func u16(s string) *uint16 {
	p, _ := windows.UTF16PtrFromString(s)
	return p
}
