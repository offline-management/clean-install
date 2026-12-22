//go:build windows

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"offline.management/diskimager/internal/winsys"
)

// efiGlobal is EFI_GLOBAL_VARIABLE, the vendor of Boot#### and BootNext.
const efiGlobal = "{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}"

var setFirmwareVar = windows.NewLazySystemDLL("kernel32.dll").NewProc("SetFirmwareEnvironmentVariableExW")

// restartToStick is the page's "Restart now": the next start, once, is
// from the Clean Install stick, so nobody has to catch the boot menu key.
// If that can't be set (no stick, legacy BIOS), the PC restarts anyway
// and the page's boot-key steps still apply.
func restartToStick() error {
	if err := bootNextStick(); err != nil {
		guiLog.Printf("restart: starting from the stick next could not be set, restarting anyway: %v", err)
	} else {
		guiLog.Printf("restart: the PC starts from the stick next")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return winsys.HiddenCmd(ctx, winsys.System32("shutdown.exe"), "/r", "/t", "5", "/d", "p:4:1",
		"/c", "Clean Install: starting from the USB stick").Run()
}

// bootNextStick adds a boot entry for the Clean Install stick and makes it
// the next start (BootNext, which the firmware clears once used).
func bootNextStick() error {
	out, err := winsys.PowerShell(context.Background(), `
foreach ($v in @(Get-Volume -FileSystemLabel '`+stickLabel+`' -ErrorAction SilentlyContinue)) {
  $p = $v | Get-Partition; $d = $p | Get-Disk
  if ($d.BusType -eq 'USB' -and $d.PartitionStyle -eq 'MBR') {
    'stick {0} {1} {2} {3} {4}' -f $d.Signature, $p.PartitionNumber, $p.Offset, $p.Size, $d.LogicalSectorSize
  }
}`, nil)
	if err != nil {
		return err
	}
	var lines []string
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); strings.HasPrefix(l, "stick ") {
			lines = append(lines, l)
		}
	}
	if len(lines) != 1 {
		return fmt.Errorf("%d Clean Install sticks plugged in", len(lines))
	}
	var sig, part uint32
	var off, size, sector uint64
	if _, err := fmt.Sscanf(lines[0], "stick %d %d %d %d %d", &sig, &part, &off, &size, &sector); err != nil || sector == 0 {
		return fmt.Errorf("reading the stick's layout: %q", lines[0])
	}
	file := `\EFI\BOOT\BOOTX64.EFI`
	if runtime.GOARCH == "arm64" {
		file = `\EFI\BOOT\BOOTAA64.EFI`
	}
	opt := loadOption("Clean Install USB stick", part, off/sector, size/sector, sig, file)
	if err := winsys.EnablePrivilege("SeSystemEnvironmentPrivilege"); err != nil {
		return err
	}
	if err := setEFIVar(fmt.Sprintf("Boot%04X", stickBootNumber), opt); err != nil {
		return err
	}
	next := make([]byte, 2)
	binary.LittleEndian.PutUint16(next, stickBootNumber)
	return setEFIVar("BootNext", next)
}

func setEFIVar(name string, value []byte) error {
	n, _ := windows.UTF16PtrFromString(name)
	g, _ := windows.UTF16PtrFromString(efiGlobal)
	const attrs = 7 // non-volatile, boot service and runtime access
	r, _, err := setFirmwareVar.Call(uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(g)),
		uintptr(unsafe.Pointer(&value[0])), uintptr(len(value)), attrs)
	if r == 0 {
		if errors.Is(err, windows.ERROR_INVALID_FUNCTION) {
			return errors.New("this PC started Windows in legacy BIOS mode")
		}
		return fmt.Errorf("setting %s: %w", name, err)
	}
	return nil
}
